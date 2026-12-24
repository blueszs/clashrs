use super::http_client::{HttpClient, HttpError, download, forces_download};
use maxminddb::{MaxMindDbError, geoip2};
use std::{fs, io, net::IpAddr, path::Path, sync::Arc};
use tracing::{debug, info, warn};

pub static DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL: &str =
    "https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb";
pub static DEFAULT_ASN_MMDB_DOWNLOAD_URL: &str = "https://git.io/GeoLite2-ASN.mmdb";

pub struct Mmdb {
    reader: maxminddb::Reader<Vec<u8>>,
}

pub type MmdbLookup = Arc<dyn MmdbLookupTrait + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum MmdbError {
    #[error("mmdb download failed: {0}")]
    Download(#[from] HttpError),
    #[error("cant open mmdb `{path}`: {source}")]
    Open {
        path: String,
        #[source]
        source: MaxMindDbError,
    },
}

/// A lookup that found no record of the kind asked for.
#[derive(Debug, thiserror::Error)]
enum NotFound {
    #[error("country not found")]
    Country,
    #[error("asn not found")]
    Asn,
}

impl From<NotFound> for io::Error {
    fn from(err: NotFound) -> Self {
        io::Error::new(io::ErrorKind::NotFound, err)
    }
}

// mockall can't seem to mock the return value mmdb::Country<'a> with lifetime
// issue
#[derive(Debug)]
pub struct MmdbLookupCountry {
    /// Country codes and service tags, e.g. `["TELEGRAM", "NL"]`. Not empty.
    pub codes: Vec<String>,
}

impl MmdbLookupCountry {
    pub fn matches(&self, code: &str) -> bool {
        self.codes.iter().any(|c| c.eq_ignore_ascii_case(code))
    }

    /// The code to display: the first country, or else the first tag.
    pub fn display_code(&self) -> String {
        let country = self.codes.iter().find(|code| code.len() == 2);
        country.or(self.codes.first()).cloned().unwrap_or_default()
    }
}

#[derive(Debug)]
pub struct MmdbLookupAsn {
    pub number: Option<u32>,
    pub asn_name: String,
}

#[cfg_attr(test, mockall::automock)]
pub trait MmdbLookupTrait {
    fn lookup_country(&self, ip: IpAddr) -> std::io::Result<MmdbLookupCountry>;
    fn lookup_asn(&self, ip: IpAddr) -> std::io::Result<MmdbLookupAsn>;
}

impl MmdbLookupTrait for Mmdb {
    fn lookup_country(&self, ip: IpAddr) -> std::io::Result<MmdbLookupCountry> {
        let record = self.reader.lookup(ip).map_err(io::Error::other)?;
        let mut codes = if let Ok(country) = record.decode::<geoip2::Country>() {
            let code = country.and_then(|c| c.country.iso_code);
            code.map(str::to_owned).into_iter().collect()
        } else if let Ok(code) = record.decode::<String>() {
            // mihomo's geoip.metadb stores a string or a list of strings.
            code.into_iter().collect()
        } else {
            let codes = record.decode::<Vec<String>>().map_err(io::Error::other)?;
            codes.unwrap_or_default()
        };
        codes.retain(|code| !code.is_empty());
        if codes.is_empty() {
            return Err(NotFound::Country.into());
        }
        codes
            .iter_mut()
            .for_each(|code| code.make_ascii_uppercase());
        Ok(MmdbLookupCountry { codes })
    }

    fn lookup_asn(&self, ip: IpAddr) -> std::io::Result<MmdbLookupAsn> {
        match self
            .reader
            .lookup(ip)
            .map_err(io::Error::other)?
            .decode::<geoip2::Asn>()
        {
            Err(err) => Err(io::Error::other(err)),
            Ok(Some(asn)) => Ok(MmdbLookupAsn {
                number: asn.autonomous_system_number,
                asn_name: asn
                    .autonomous_system_organization
                    .unwrap_or_default()
                    .to_string(),
            }),
            Ok(None) => Err(NotFound::Asn.into()),
        }
    }
}

impl Mmdb {
    pub fn open_verified(path: &Path) -> Result<Self, MaxMindDbError> {
        let reader = maxminddb::Reader::open_readfile(path)?;
        reader.verify()?;
        Ok(Self { reader })
    }

    pub async fn new<P: AsRef<Path>>(
        path: P,
        download_url: String,
        http_client: HttpClient,
    ) -> Result<Mmdb, MmdbError> {
        debug!("mmdb path: {}", path.as_ref().to_string_lossy());
        let reader = Self::load_mmdb(path, download_url, &http_client).await?;
        Ok(Self { reader })
    }

    async fn load_mmdb<P: AsRef<Path>>(
        path: P,
        download_url: String,
        http_client: &HttpClient,
    ) -> Result<maxminddb::Reader<Vec<u8>>, MmdbError> {
        let mmdb_file = path.as_ref().to_path_buf();

        if !mmdb_file.exists() || forces_download(&download_url) {
            info!("downloading mmdb from {}", download_url);
            download(&download_url, &mmdb_file, http_client).await?;
        }

        match maxminddb::Reader::open_readfile(&path) {
            Ok(r) => Ok(r),
            Err(e) => {
                warn!(
                    "invalid mmdb `{}`: {}, trying to download again",
                    path.as_ref().to_string_lossy(),
                    e.to_string()
                );

                // try to download again; ignore ENOENT — another concurrent
                // caller may have already removed the file
                let _ = fs::remove_file(&mmdb_file);

                info!(
                    "mmdb {:?} corrupt, re-downloading mmdb from {download_url}",
                    mmdb_file.file_name()
                );
                download(&download_url, &mmdb_file, http_client).await?;
                maxminddb::Reader::open_readfile(&path).map_err(|source| {
                    MmdbError::Open {
                        path: path.as_ref().to_string_lossy().into_owned(),
                        source,
                    }
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a one-node IPv4 MMDB by replacing the data record inside the
    /// test fixture while keeping its search tree and metadata footer intact.
    fn mmdb_with_record(data_record: &[u8]) -> Mmdb {
        let template = include_bytes!("../../tests/data/geo-update.mmdb");
        let marker = b"\xab\xcd\xefMaxMind.com";
        let meta_pos = template
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("metadata marker");
        // 1 node (6 bytes) + 16-byte null separator = 22 bytes before data
        // section.
        let mut bytes = Vec::from(&template[..22]);
        bytes.extend_from_slice(data_record);
        bytes.extend_from_slice(&template[meta_pos..]);
        let reader = maxminddb::Reader::from_source(bytes).expect("valid mmdb");
        Mmdb { reader }
    }

    fn mmdb_str(s: &str) -> Vec<u8> {
        assert!(s.len() < 29);
        let mut out = vec![0x40 | (s.len() as u8)];
        out.extend_from_slice(s.as_bytes());
        out
    }

    fn mmdb_map(key: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![0xe1];
        if let Some(extra) = key.len().checked_sub(29) {
            out.extend([0x5d, extra as u8]);
            out.extend_from_slice(key.as_bytes());
        } else {
            out.extend(mmdb_str(key));
        }
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn lookup_country_reads_geolite2_and_mihomo_records() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let iso_code =
            |code| mmdb_map("country", &mmdb_map("iso_code", &mmdb_str(code)));
        let list = |a, b| [vec![0x02, 0x04], mmdb_str(a), mmdb_str(b)].concat();

        for (record, codes, display) in [
            (iso_code("CN"), vec!["CN"], "CN"),
            // Loyalsoldier's Country.mmdb has service tags here.
            (iso_code("TELEGRAM"), vec!["TELEGRAM"], "TELEGRAM"),
            (mmdb_str("private"), vec!["PRIVATE"], "PRIVATE"),
            (list("telegram", "nl"), vec!["TELEGRAM", "NL"], "NL"),
            (list("hk", "cn"), vec!["HK", "CN"], "HK"),
        ] {
            let country = mmdb_with_record(&record).lookup_country(ip).unwrap();
            assert_eq!(country.codes, codes);
            assert_eq!(country.display_code(), display);
            assert!(codes.iter().all(|c| country.matches(&c.to_lowercase())));
            assert!(!country.matches("US"));
        }
    }

    #[test]
    fn lookup_country_rejects_asn_records() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let db = mmdb_with_record(&mmdb_map(
            "autonomous_system_organization",
            &mmdb_str("CLOUDFLARENET"),
        ));
        assert!(db.lookup_country(ip).is_err());
        assert_eq!(db.lookup_asn(ip).unwrap().asn_name, "CLOUDFLARENET");
    }
}
