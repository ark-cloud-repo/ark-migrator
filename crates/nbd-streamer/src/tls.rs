use std::sync::{Arc, Once};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

static CRYPTO_INIT: Once = Once::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn parse_sha256_fingerprint(raw: &str) -> Result<[u8; 32], String> {
    let normalized: String = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or_else(|| raw.trim())
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if normalized.len() != 64 {
        return Err("tls fingerprint sha256 must contain 64 hex characters".to_string());
    }
    let bytes = hex::decode(&normalized).map_err(|_| "invalid hex in tls fingerprint sha256".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "tls fingerprint sha256 must decode to 32 bytes".to_string())
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if digest.as_slice().ct_eq(&self.expected).into() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "server certificate sha256 fingerprint mismatch".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_rustls_client_config(
    ca_pem: Option<&str>,
    tls_fingerprint_sha256: Option<&str>,
) -> Result<ClientConfig, String> {
    ensure_crypto_provider();
    let fp = tls_fingerprint_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ca = ca_pem.map(str::trim).filter(|s| !s.is_empty());

    if let Some(raw_fp) = fp {
        let expected = parse_sha256_fingerprint(raw_fp)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(FingerprintVerifier { expected, provider });
        return Ok(ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth());
    }

    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca {
        let mut cursor = std::io::Cursor::new(pem.as_bytes());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse ca_pem: {e}"))?;
        if certs.is_empty() {
            return Err("ca_pem did not contain any valid certificates".to_string());
        }
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err("ca_pem certificates could not be added to root store".to_string());
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    Ok(ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}
