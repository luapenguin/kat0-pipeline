// SPDX-License-Identifier: AGPL-3.0-only

//! Safe, pure-Rust outbound TLS 1.3 and mutual TLS (mTLS) client connector backed by `rustls`
//! (`ring`).

use std::{fs, path::Path, sync::Arc};

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::TlsConnector;

/// PEM-encoded CA bundle and optional mTLS client identity for connecting to `kat0-pipeline-hub`.
#[derive(Clone, Debug)]
pub struct AgentTlsConfig {
    /// PEM-encoded CA certificates trusted to verify the hub's TLS server certificate.
    pub ca_pem: Vec<u8>,
    /// Optional PEM-encoded client certificate chain for mutual TLS (mTLS).
    pub client_cert_pem: Option<Vec<u8>>,
    /// Optional PEM-encoded client private key for mutual TLS (mTLS).
    pub client_key_pem: Option<Vec<u8>>,
}

impl AgentTlsConfig {
    /// Loads CA bundle and optional mTLS client certificate/key pair from PEM files.
    pub fn from_files(
        ca_path: &Path,
        client_cert_path: Option<&Path>,
        client_key_path: Option<&Path>,
    ) -> Result<Self, String> {
        let ca_pem = fs::read(ca_path)
            .map_err(|err| format!("Failed to read CA cert {}: {err}", ca_path.display()))?;
        let client_cert_pem = match client_cert_path {
            Some(p) => Some(
                fs::read(p)
                    .map_err(|err| format!("Failed to read client cert {}: {err}", p.display()))?,
            ),
            None => None,
        };
        let client_key_pem = match client_key_path {
            Some(p) => Some(
                fs::read(p)
                    .map_err(|err| format!("Failed to read client key {}: {err}", p.display()))?,
            ),
            None => None,
        };
        if client_cert_pem.is_some() != client_key_pem.is_some() {
            return Err("mTLS requires both client certificate and client private key".to_owned());
        }
        Ok(Self {
            ca_pem,
            client_cert_pem,
            client_key_pem,
        })
    }

    /// Compiles this configuration into a [`TlsConnector`] using `rustls` with `ring`.
    pub fn build_connector(&self) -> Result<TlsConnector, String> {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&self.ca_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("Invalid CA PEM bundle: {err}"))?;
        if ca_certs.is_empty() {
            return Err("CA PEM bundle contains no certificates".to_owned());
        }
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| format!("Rejected CA certificate: {err}"))?;
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("Failed to configure TLS versions: {err}"))?
            .with_root_certificates(roots);

        let mut config = match (&self.client_cert_pem, &self.client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| format!("Invalid mTLS client cert PEM: {err}"))?;
                if certs.is_empty() {
                    return Err("mTLS client cert PEM contains no certificates".to_owned());
                }
                let key = PrivateKeyDer::from_pem_slice(key_pem)
                    .map_err(|err| format!("Invalid mTLS client key PEM: {err}"))?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|err| format!("Invalid mTLS client cert/key pair: {err}"))?
            }
            _ => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsConnector::from(Arc::new(config)))
    }
}
