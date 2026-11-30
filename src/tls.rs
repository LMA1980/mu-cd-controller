//! Mutual TLS (mTLS) configuration and client builder supporting step-ca PKI.

use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio_rustls::TlsConnector;

use crate::error::TlsError;

/// Configuration for mTLS client connections to ActionRunner-controller, MuRegist, and MuConDe-agent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsConfig {
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    pub ca_cert_pem: Option<String>,
    pub client_cert_pem: Option<String>,
    pub client_key_pem: Option<String>,
}

impl TlsConfig {
    /// Initialize with filesystem paths to PEM certificate material.
    pub fn from_paths(
        ca_cert_path: impl AsRef<Path>,
        client_cert_path: impl AsRef<Path>,
        client_key_path: impl AsRef<Path>,
    ) -> Self {
        Self {
            ca_cert_path: Some(ca_cert_path.as_ref().to_path_buf()),
            client_cert_path: Some(client_cert_path.as_ref().to_path_buf()),
            client_key_path: Some(client_key_path.as_ref().to_path_buf()),
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
        }
    }

    /// Initialize with in-memory PEM string contents (convenient for testing and dynamic config).
    pub fn from_pem_strings(
        ca_cert_pem: impl Into<String>,
        client_cert_pem: impl Into<String>,
        client_key_pem: impl Into<String>,
    ) -> Self {
        Self {
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
            ca_cert_pem: Some(ca_cert_pem.into()),
            client_cert_pem: Some(client_cert_pem.into()),
            client_key_pem: Some(client_key_pem.into()),
        }
    }

    /// Returns `true` when any CA certificate or client identity material is configured.
    pub fn has_tls_material(&self) -> bool {
        self.ca_cert_path.is_some()
            || self.client_cert_path.is_some()
            || self.client_key_path.is_some()
            || self.ca_cert_pem.is_some()
            || self.client_cert_pem.is_some()
            || self.client_key_pem.is_some()
    }

    /// Ensures the default crypto provider is installed.
    pub fn ensure_crypto_provider() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    }

    /// Load root CA certificates from configured path or memory.
    pub fn load_ca_certificates(&self) -> Result<Vec<CertificateDer<'static>>, TlsError> {
        if let Some(ref pem) = self.ca_cert_pem {
            let mut cursor = Cursor::new(pem.as_bytes());
            let certs = CertificateDer::pem_reader_iter(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    TlsError::InvalidCertificate(format!("Failed to parse CA PEM: {e}"))
                })?;
            if certs.is_empty() {
                return Err(TlsError::InvalidCertificate(
                    "CA PEM contains no certificates".into(),
                ));
            }
            Ok(certs)
        } else if let Some(ref path) = self.ca_cert_path {
            let file = File::open(path)?;
            let mut reader = BufReader::new(file);
            let certs = CertificateDer::pem_reader_iter(&mut reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    TlsError::InvalidCertificate(format!("Failed to parse CA file: {e}"))
                })?;
            if certs.is_empty() {
                return Err(TlsError::InvalidCertificate(format!(
                    "File {} contains no certificates",
                    path.display()
                )));
            }
            Ok(certs)
        } else {
            Ok(Vec::new())
        }
    }

    /// Load client certificates from configured path or memory.
    pub fn load_client_certificates(&self) -> Result<Vec<CertificateDer<'static>>, TlsError> {
        if let Some(ref pem) = self.client_cert_pem {
            let mut cursor = Cursor::new(pem.as_bytes());
            let certs = CertificateDer::pem_reader_iter(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    TlsError::InvalidCertificate(format!("Failed to parse client cert PEM: {e}"))
                })?;
            if certs.is_empty() {
                return Err(TlsError::InvalidCertificate(
                    "Client cert PEM contains no certificates".into(),
                ));
            }
            Ok(certs)
        } else if let Some(ref path) = self.client_cert_path {
            let file = File::open(path)?;
            let mut reader = BufReader::new(file);
            let certs = CertificateDer::pem_reader_iter(&mut reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    TlsError::InvalidCertificate(format!("Failed to parse client cert file: {e}"))
                })?;
            if certs.is_empty() {
                return Err(TlsError::InvalidCertificate(format!(
                    "File {} contains no certificates",
                    path.display()
                )));
            }
            Ok(certs)
        } else {
            Ok(Vec::new())
        }
    }

    /// Load client private key from configured path or memory.
    pub fn load_client_key(&self) -> Result<Option<PrivateKeyDer<'static>>, TlsError> {
        if let Some(ref pem) = self.client_key_pem {
            let mut cursor = Cursor::new(pem.as_bytes());
            let key = PrivateKeyDer::from_pem_reader(&mut cursor).map_err(|e| {
                TlsError::InvalidPrivateKey(format!("Failed to parse private key PEM: {e}"))
            })?;
            Ok(Some(key))
        } else if let Some(ref path) = self.client_key_path {
            let file = File::open(path)?;
            let mut reader = BufReader::new(file);
            let key = PrivateKeyDer::from_pem_reader(&mut reader).map_err(|e| {
                TlsError::InvalidPrivateKey(format!("Failed to parse private key file: {e}"))
            })?;
            Ok(Some(key))
        } else {
            Ok(None)
        }
    }

    /// Builds a rustls `ClientConfig` configured with mTLS credentials.
    pub fn build_rustls_client_config(&self) -> Result<rustls::ClientConfig, TlsError> {
        Self::ensure_crypto_provider();

        let mut root_store = rustls::RootCertStore::empty();
        let ca_certs = self.load_ca_certificates()?;
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                TlsError::InvalidCertificate(format!("Failed to add cert to root store: {e}"))
            })?;
        }

        let client_certs = self.load_client_certificates()?;
        let client_key = self.load_client_key()?;

        let builder = rustls::ClientConfig::builder().with_root_certificates(root_store);

        let config = match (client_certs, client_key) {
            (certs, Some(key)) if !certs.is_empty() => builder.with_client_auth_cert(certs, key)?,
            (certs, None) if !certs.is_empty() => {
                return Err(TlsError::InvalidPrivateKey(
                    "Client certificate configured without a private key".into(),
                ));
            }
            (certs, Some(_)) if certs.is_empty() => {
                return Err(TlsError::InvalidCertificate(
                    "Client private key configured without a certificate".into(),
                ));
            }
            _ => builder.with_no_client_auth(),
        };

        Ok(config)
    }

    /// Builds a `tokio_rustls::TlsConnector`.
    pub fn build_tls_connector(&self) -> Result<TlsConnector, TlsError> {
        let config = self.build_rustls_client_config()?;
        Ok(TlsConnector::from(Arc::new(config)))
    }

    /// Builds a configured `reqwest::ClientBuilder` with HTTPS-only mTLS and custom CA support.
    pub fn build_reqwest_client_builder(&self) -> Result<reqwest::ClientBuilder, TlsError> {
        let mut builder = reqwest::Client::builder().https_only(true);

        // Add root CA certificates if provided
        if let Some(ref pem) = self.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| TlsError::InvalidCertificate(format!("Reqwest CA PEM error: {e}")))?;
            builder = builder.add_root_certificate(cert);
        } else if let Some(ref path) = self.ca_cert_path {
            let bytes = std::fs::read(path)?;
            let cert = reqwest::Certificate::from_pem(&bytes)
                .map_err(|e| TlsError::InvalidCertificate(format!("Reqwest CA file error: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        // Add client identity (cert + key) if provided
        let client_pem = match (&self.client_cert_pem, &self.client_key_pem) {
            (Some(cert), Some(key)) => Some(format!("{cert}\n{key}")),
            (Some(_), None) => {
                return Err(TlsError::InvalidPrivateKey(
                    "Client certificate PEM configured without a private key".into(),
                ));
            }
            (None, Some(_)) => {
                return Err(TlsError::InvalidCertificate(
                    "Client private key PEM configured without a certificate".into(),
                ));
            }
            (None, None) => match (&self.client_cert_path, &self.client_key_path) {
                (Some(cert_path), Some(key_path)) => {
                    let cert = std::fs::read_to_string(cert_path)?;
                    let key = std::fs::read_to_string(key_path)?;
                    Some(format!("{cert}\n{key}"))
                }
                (Some(_), None) => {
                    return Err(TlsError::InvalidPrivateKey(
                        "Client certificate configured without a private key".into(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(TlsError::InvalidCertificate(
                        "Client private key configured without a certificate".into(),
                    ));
                }
                _ => None,
            },
        };

        if let Some(combined_pem) = client_pem {
            let identity = reqwest::Identity::from_pem(combined_pem.as_bytes()).map_err(|e| {
                TlsError::InvalidCertificate(format!("Reqwest identity error: {e}"))
            })?;
            builder = builder.identity(identity);
        }

        Ok(builder)
    }

    /// Builds a configured `reqwest::Client` with mTLS and custom CA support.
    pub fn build_reqwest_client(&self) -> Result<reqwest::Client, TlsError> {
        self.build_reqwest_client_builder()?.build().map_err(|e| {
            TlsError::InvalidCertificate(format!("Failed to build reqwest client: {e}"))
        })
    }
}

/// Builds a `rustls::ServerConfig` enforcing mutual TLS (`WebPkiClientVerifier`) backed by
/// the `step-ca` CA certificate chain.
pub fn build_tls_server_config(
    ca_cert_path: impl AsRef<Path>,
    server_cert_path: impl AsRef<Path>,
    server_key_path: impl AsRef<Path>,
) -> Result<rustls::ServerConfig, TlsError> {
    TlsConfig::ensure_crypto_provider();

    let ca_file = File::open(ca_cert_path.as_ref())?;
    let mut ca_reader = BufReader::new(ca_file);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::InvalidCertificate(format!("Failed to parse CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(TlsError::InvalidCertificate(format!(
            "CA file {} contains no certificates",
            ca_cert_path.as_ref().display()
        )));
    }

    let mut root_store = rustls::RootCertStore::empty();
    for cert in ca_certs {
        root_store.add(cert).map_err(|e| {
            TlsError::InvalidCertificate(format!("Failed to add CA cert to root store: {e}"))
        })?;
    }

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
        .build()
        .map_err(|e| {
            TlsError::InvalidCertificate(format!("Failed to build mTLS client verifier: {e}"))
        })?;

    let srv_file = File::open(server_cert_path.as_ref())?;
    let mut srv_reader = BufReader::new(srv_file);
    let srv_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut srv_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            TlsError::InvalidCertificate(format!("Failed to parse server cert PEM: {e}"))
        })?;
    if srv_certs.is_empty() {
        return Err(TlsError::InvalidCertificate(format!(
            "Server cert file {} contains no certificates",
            server_cert_path.as_ref().display()
        )));
    }

    let key_file = File::open(server_key_path.as_ref())?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| {
            TlsError::InvalidPrivateKey(format!("Failed to parse server private key PEM: {e}"))
        })?
        .ok_or_else(|| {
            TlsError::InvalidPrivateKey(format!(
                "Server key file {} contains no private key",
                server_key_path.as_ref().display()
            ))
        })?;

    let mut config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(srv_certs, key)
        .map_err(|e| {
            TlsError::InvalidCertificate(format!("Failed to build server TLS config: {e}"))
        })?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_config_builds_client() {
        let cfg = TlsConfig::default();
        let client = cfg.build_reqwest_client();
        assert!(client.is_ok());
    }

    #[test]
    fn test_invalid_pem_fails_cleanly() {
        let cfg =
            TlsConfig::from_pem_strings("not-a-valid-cert", "not-a-valid-cert", "not-a-valid-key");
        assert!(cfg.load_ca_certificates().is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_custom_ca_cert_pem_builds_client_with_root_certificate() {
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test Custom CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let cfg = TlsConfig {
            ca_cert_pem: Some(ca_cert.pem()),
            ..Default::default()
        };
        let client = cfg.build_reqwest_client();
        assert!(
            client.is_ok(),
            "Client should successfully build with custom root CA certificate PEM"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_custom_ca_cert_path_builds_client_with_root_certificate() {
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test File CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let temp_dir = tempfile::tempdir().unwrap();
        let ca_path = temp_dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        let cfg = TlsConfig {
            ca_cert_path: Some(ca_path),
            ..Default::default()
        };
        let client = cfg.build_reqwest_client();
        assert!(
            client.is_ok(),
            "Client should successfully build with custom root CA certificate file path"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_client_mtls_identity_builds_client() {
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let client_params = rcgen::CertificateParams::new(vec!["client-identity".into()]).unwrap();
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

        let cfg = TlsConfig {
            client_cert_pem: Some(client_cert.pem()),
            client_key_pem: Some(client_key.serialize_pem()),
            ..Default::default()
        };
        let client = cfg.build_reqwest_client();
        assert!(
            client.is_ok(),
            "Client should successfully build with client mTLS certificate and key PEM"
        );
    }

    #[test]
    fn test_has_tls_material_reflects_configured_fields() {
        assert!(!TlsConfig::default().has_tls_material());
        assert!(TlsConfig {
            ca_cert_path: Some(PathBuf::from("/tmp/ca.pem")),
            ..Default::default()
        }
        .has_tls_material());
        assert!(TlsConfig {
            client_cert_pem: Some("cert".into()),
            ..Default::default()
        }
        .has_tls_material());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_build_rustls_client_config_rejects_partial_client_identity() {
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let client_params = rcgen::CertificateParams::new(vec!["client-identity".into()]).unwrap();
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

        let cert_only = TlsConfig {
            client_cert_pem: Some(client_cert.pem()),
            ..Default::default()
        };
        assert!(matches!(
            cert_only.build_rustls_client_config(),
            Err(TlsError::InvalidPrivateKey(_))
        ));

        let key_only = TlsConfig {
            client_key_pem: Some(client_key.serialize_pem()),
            ..Default::default()
        };
        assert!(matches!(
            key_only.build_rustls_client_config(),
            Err(TlsError::InvalidCertificate(_))
        ));
    }
}
