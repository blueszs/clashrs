use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json,
    extract::{Query, State},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::{ApiError, restart::refuse_process_change};
use crate::app::{
    api::AppState,
    http_client::{HttpClient, HttpError, download_to_temp},
    process,
    process::ProcessControl,
};

const LATEST_RELEASE: &str =
    "https://api.github.com/repos/oxi-proxy/clash-rs/releases/latest";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
enum UpgradeError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("timed out checking for a new release")]
    CheckTimeout(#[source] tokio::time::error::Elapsed),
    #[error("failed to check for a new release: {0}")]
    Check(#[source] HttpError),
    #[error("unexpected release metadata: {0}")]
    Metadata(#[source] serde_json::Error),
    #[error("unsupported version '{version}'")]
    UnsupportedVersion {
        version: String,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("release {version} has no {name}")]
    MissingAsset { version: String, name: String },
    #[error("{0} has no SHA-256 digest")]
    MissingDigest(String),
    #[error("executable has no parent directory")]
    NoParent,
    #[error("timed out downloading the new binary")]
    DownloadTimeout(#[source] tokio::time::error::Elapsed),
    #[error("failed to download {name} to {}: {source}", dir.display())]
    Download {
        name: String,
        dir: PathBuf,
        #[source]
        source: HttpError,
    },
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
    #[error("{0} does not match its SHA-256 digest")]
    DigestMismatch(String),
    #[error("the new binary did not respond")]
    NoResponse(#[source] tokio::time::error::Elapsed),
    #[error("the new binary cannot run on this system: {0}")]
    CannotRun(#[source] std::io::Error),
    #[error("the new binary failed its version check ({status}): {stdout}{stderr}")]
    VersionCheck {
        status: std::process::ExitStatus,
        stdout: String,
        stderr: String,
    },
    #[error("failed to back up {}: {source}", path.display())]
    Backup {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to install the new binary: {0}")]
    Install(#[source] std::io::Error),
    #[cfg(not(unix))]
    #[error("failed to restore {} from {}: {source}", exe.display(), old.display())]
    Restore {
        exe: PathBuf,
        old: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Deserialize)]
pub struct UpgradeQuery {
    channel: Option<String>,
    force: Option<String>,
}

#[derive(Serialize)]
pub struct UpgradeResponse {
    status: &'static str,
    updated: bool,
    version: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
}

/// Replace the running binary with the latest stable release and restart.
/// Requests and responses follow Mihomo's `POST /upgrade`, which dashboards
/// such as zashboard and metacubexd call.
pub async fn handle(
    State(state): State<Arc<AppState>>,
    Query(query): Query<UpgradeQuery>,
) -> Result<Json<UpgradeResponse>, ApiError> {
    refuse_process_change(&state)?;
    let control = state.process.clone();
    match query
        .channel
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("" | "auto" | "release") => {}
        Some(channel) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported channel '{channel}'"),
            ));
        }
    }
    // Reinstalls the latest release even when it is not newer.
    let force = query.force.as_deref() == Some("true");
    let Some(guard) = control.try_lock_executable() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an upgrade is already in progress",
        ));
    };
    // The binary on disk may already be the new one.
    if control.restart_pending() {
        return Err(ApiError::new(StatusCode::CONFLICT, "a restart is pending"));
    }
    if control.upgrade_installed() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the upgrade is installed; restart to finish it",
        ));
    }
    // This client follows the routing rules, so GitHub is reached through a
    // proxy when the config says so.
    let client = state.components.read().unwrap().geo_client.clone();
    // A separate task, so that closing the page does not abort the upgrade.
    let task = tokio::spawn(async move {
        let result = upgrade(&client, force, &control).await;
        drop(guard);
        result.inspect_err(|e| warn!("upgrade failed: {e}"))
    });
    match task.await.unwrap_or_else(|e| Err(e.into())) {
        Ok(Some(version)) => {
            info!("upgraded to {version}, restarting");
            Ok(Json(UpgradeResponse {
                status: "ok",
                updated: true,
                version,
            }))
        }
        // Mihomo reports this as an error, with this exact message.
        Ok(None) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            concat!(
                "update error: already using latest version ",
                env!("CLASH_VERSION_OVERRIDE")
            ),
        )),
        Err(e) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            e.to_string(),
        )),
    }
}

async fn upgrade(
    client: &HttpClient,
    force: bool,
    control: &Arc<ProcessControl>,
) -> Result<Option<String>, UpgradeError> {
    let metadata = tokio::time::timeout(
        CHECK_TIMEOUT,
        download_to_temp(LATEST_RELEASE, &std::env::temp_dir(), client),
    )
    .await
    .map_err(UpgradeError::CheckTimeout)?
    .map_err(UpgradeError::Check)?;
    let release: Release = serde_json::from_slice(&fs::read(metadata.path())?)
        .map_err(UpgradeError::Metadata)?;

    let version = release.tag_name.trim_start_matches('v');
    if !force && !is_newer(version, env!("CARGO_PKG_VERSION"))? {
        return Ok(None);
    }

    let name = format!(
        "clash-rs-{}{}",
        env!("CLASH_RELEASE_TARGET"),
        std::env::consts::EXE_SUFFIX
    );
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == name)
        .ok_or_else(|| UpgradeError::MissingAsset {
            version: version.to_owned(),
            name: name.clone(),
        })?;
    let digest = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .ok_or_else(|| UpgradeError::MissingDigest(name.clone()))?;

    let exe = process::executable()?;
    let dir = exe.parent().ok_or(UpgradeError::NoParent)?;
    info!("downloading {name} {version}");
    let download = tokio::time::timeout(
        DOWNLOAD_TIMEOUT,
        download_to_temp(&asset.browser_download_url, dir, client),
    )
    .await
    .map_err(UpgradeError::DownloadTimeout)?
    .map_err(|source| UpgradeError::Download {
        name: name.clone(),
        dir: dir.to_owned(),
        source,
    })?;
    let (download, actual) = tokio::task::spawn_blocking(move || {
        // Make sure the content is on disk before the file takes the place of
        // the binary.
        download.as_file().sync_all()?;
        let hash = sha256(download.path())?;
        Ok::<_, std::io::Error>((download, hash))
    })
    .await??;
    if actual != digest {
        return Err(UpgradeError::DigestMismatch(name));
    }

    // Linux refuses to execute a file that is still open for writing.
    let new = download.into_temp_path();
    #[cfg(unix)]
    fs::set_permissions(&new, fs::metadata(&exe)?.permissions())?;
    check_binary(&new, version).await?;

    replace(&exe, new)?;
    control.mark_upgrade_installed();
    control.schedule_restart();
    Ok(Some(version.to_owned()))
}

fn sha256(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        match std::io::Read::read(&mut file, &mut buf)? {
            0 => return Ok(hex::encode(hasher.finalize())),
            n => hasher.update(&buf[..n]),
        }
    }
}

/// Nightlies carry the version of the release they follow, so only the numeric
/// part counts: a nightly must not be "upgraded" to the older release.
fn is_newer(candidate: &str, current: &str) -> Result<bool, UpgradeError> {
    let parse = |version: &str| {
        version
            .split('.')
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| UpgradeError::UnsupportedVersion {
                version: version.to_owned(),
                source,
            })
    };
    Ok(parse(candidate)? > parse(current)?)
}

/// Make sure the new binary runs on this machine before switching to it.
async fn check_binary(path: &Path, version: &str) -> Result<(), UpgradeError> {
    let output = tokio::time::timeout(
        CHECK_TIMEOUT,
        tokio::process::Command::new(path)
            .arg("-V")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(UpgradeError::NoResponse)?
    .map_err(UpgradeError::CannotRun)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || !stdout.trim().ends_with(version) {
        return Err(UpgradeError::VersionCheck {
            status: output.status,
            stdout: stdout.into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(())
}

/// Install the new binary. The old one stays as `<name>.old`, a way back.
fn replace(exe: &Path, new: tempfile::TempPath) -> Result<(), UpgradeError> {
    let mut old = exe.as_os_str().to_owned();
    old.push(".old");
    let old = PathBuf::from(old);
    // On Unix the binary can be swapped in one step, so it never goes missing.
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&old);
        if fs::hard_link(exe, &old).is_err() {
            fs::copy(exe, &old).map_err(|source| UpgradeError::Backup {
                path: exe.to_owned(),
                source,
            })?;
        }
        new.persist(exe)
            .map_err(|e| UpgradeError::Install(e.error))?;
        // A rename is only durable once its directory is.
        if let Some(dir) = exe.parent()
            && let Err(e) = fs::File::open(dir).and_then(|dir| dir.sync_all())
        {
            warn!("failed to sync {}: {e}", dir.display());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    replace_by_rename(exe, &old, new)
}

/// Windows cannot replace a running executable, only rename it.
#[cfg(not(unix))]
fn replace_by_rename(
    exe: &Path,
    old: &Path,
    new: tempfile::TempPath,
) -> Result<(), UpgradeError> {
    fs::rename(exe, old).map_err(|source| UpgradeError::Backup {
        path: exe.to_owned(),
        source,
    })?;
    if let Err(e) = new.persist(exe) {
        fs::rename(old, exe).map_err(|source| UpgradeError::Restore {
            exe: exe.to_owned(),
            old: old.to_owned(),
            source,
        })?;
        return Err(UpgradeError::Install(e.error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("0.10.0", "0.9.9").unwrap());
        assert!(!is_newer("0.11.0", "0.11.0").unwrap());
        assert!(!is_newer("0.10.12", "0.11.0").unwrap());
        assert!(is_newer("latest", "0.11.0").is_err());
    }

    #[test]
    fn hashes_files() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), "abc").unwrap();
        assert_eq!(
            sha256(file.path()).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn replace_keeps_a_backup_and_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("clash-rs");
        let new = |content: &str| {
            let file = tempfile::NamedTempFile::new_in(&dir).unwrap();
            fs::write(file.path(), content).unwrap();
            file.into_temp_path()
        };
        let old = dir.path().join("clash-rs.old");
        fs::write(&exe, "1").unwrap();

        replace(&exe, new("2")).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"2");
        assert_eq!(fs::read(&old).unwrap(), b"1");

        let missing = new("3");
        fs::remove_file(&missing).unwrap();
        assert!(replace(&exe, missing).is_err());
        assert_eq!(fs::read(&exe).unwrap(), b"2");
    }
}
