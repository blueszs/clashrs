use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{fs, path::Path};

use std::io;

fn read(what: &str, path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path).map_err(|e| {
        let path = path.display();
        io::Error::new(e.kind(), format!("failed to read {what} {path}: {e}"))
    })
}

pub fn load_cert_chain(
    cert_path: &Path,
) -> std::io::Result<Vec<CertificateDer<'static>>> {
    let cert_chain = read("certificate file", cert_path)?;
    if cert_path.extension().is_some_and(|x| x == "der") {
        Ok(vec![CertificateDer::from(cert_chain)])
    } else {
        rustls_pemfile::certs(&mut &*cert_chain).collect::<Result<_, _>>()
    }
}

pub fn load_priv_key(key_path: &Path) -> std::io::Result<PrivateKeyDer<'static>> {
    let key = read("private key file", key_path)?;
    if key_path.extension().is_some_and(|x| x == "der") {
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
    } else {
        rustls_pemfile::private_key(&mut &*key)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no private key found")
        })
    }
}

pub fn self_signed_cert()
-> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(["localhost".to_owned()])
            .map_err(io::Error::other)?;
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    Ok((vec![cert.der().clone()], key.into()))
}
