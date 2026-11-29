// SPDX-License-Identifier: AGPL-3.0-only

//! Safe, pure-Rust TLS 1.3 and mutual TLS (mTLS) server acceptor backed by `rustls` (`ring`).

use std::{fs, path::Path, sync::Arc};

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio_rustls::TlsAcceptor;

use crate::error::HubError;

/// PEM-encoded TLS/mTLS server identity and optional client CA bundle.
#[derive(Clone, Debug)]
pub struct HubTlsConfig {
    /// PEM-encoded server certificate chain.
    pub cert_pem: Vec<u8>,
    /// PEM-encoded server private key (PKCS#8, PKCS#1, or SEC1).
    pub key_pem: Vec<u8>,
    /// Optional PEM-encoded CA certificates enabling mandatory mutual TLS (mTLS) client auth.
    pub client_ca_pem: Option<Vec<u8>>,
}

impl HubTlsConfig {
    /// Loads PEM certificate, private key, and optional client CA bundle from disk.
    pub fn from_files(
        cert_path: &Path,
        key_path: &Path,
        client_ca_path: Option<&Path>,
    ) -> Result<Self, HubError> {
        let cert_pem = fs::read(cert_path).map_err(|err| {
            HubError::BadRequest(format!(
                "Failed to read TLS cert {}: {err}",
                cert_path.display()
            ))
        })?;
        let key_pem = fs::read(key_path).map_err(|err| {
            HubError::BadRequest(format!(
                "Failed to read TLS key {}: {err}",
                key_path.display()
            ))
        })?;
        let client_ca_pem = match client_ca_path {
            Some(path) => Some(fs::read(path).map_err(|err| {
                HubError::BadRequest(format!(
                    "Failed to read TLS client CA {}: {err}",
                    path.display()
                ))
            })?),
            None => None,
        };
        Ok(Self {
            cert_pem,
            key_pem,
            client_ca_pem,
        })
    }

    /// Compiles this TLS configuration into a [`TlsAcceptor`] using `rustls` with `ring`.
    pub fn build_acceptor(&self) -> Result<TlsAcceptor, HubError> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&self.cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| HubError::BadRequest(format!("Invalid TLS server cert PEM: {err}")))?;
        if certs.is_empty() {
            return Err(HubError::BadRequest(
                "TLS server cert PEM contains no certificates".to_owned(),
            ));
        }

        let key = PrivateKeyDer::from_pem_slice(&self.key_pem)
            .map_err(|err| HubError::BadRequest(format!("Invalid TLS server key PEM: {err}")))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                HubError::Internal(format!("Failed to configure TLS versions: {err}"))
            })?;

        let mut server_config = match &self.client_ca_pem {
            Some(ca_pem) => {
                let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| {
                        HubError::BadRequest(format!("Invalid TLS client CA PEM: {err}"))
                    })?;
                if ca_certs.is_empty() {
                    return Err(HubError::BadRequest(
                        "TLS client CA PEM contains no certificates".to_owned(),
                    ));
                }
                let mut roots = RootCertStore::empty();
                for cert in ca_certs {
                    roots.add(cert).map_err(|err| {
                        HubError::BadRequest(format!("Rejected client CA certificate: {err}"))
                    })?;
                }
                let verifier = WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|err| {
                    HubError::Internal(format!("Failed to build mTLS client verifier: {err}"))
                })?;
                builder
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(certs, key)
                    .map_err(|err| {
                        HubError::BadRequest(format!("Invalid TLS cert/key pair: {err}"))
                    })?
            }
            None => builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| HubError::BadRequest(format!("Invalid TLS cert/key pair: {err}")))?,
        };
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(TlsAcceptor::from(Arc::new(server_config)))
    }
}
