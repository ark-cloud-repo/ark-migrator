use std::path::Path;
use std::time::Duration;

use reqwest::Body;
use tokio::fs::File;
use tokio_util::io::ReaderStream;
use url::Url;

use crate::error::StreamError;
use crate::tls::build_rustls_client_config;

const CDI_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct CdiUploadConfig {
    pub upload_proxy_url: String,
    pub upload_token: String,
    pub ca_pem: Option<String>,
    pub tls_fingerprint_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiUploadResult {
    pub status_code: u16,
    pub bytes_uploaded: u64,
}

pub async fn upload_file_to_cdi(
    file_path: &Path,
    cfg: &CdiUploadConfig,
) -> Result<CdiUploadResult, StreamError> {
    let parsed = Url::parse(&cfg.upload_proxy_url)
        .map_err(|_| StreamError::InvalidUri(cfg.upload_proxy_url.clone()))?;
    if parsed.scheme() != "https" {
        return Err(StreamError::InvalidUri(
            "cdi upload_proxy_url must use https scheme".to_string(),
        ));
    }
    let tls_cfg = build_rustls_client_config(
        cfg.ca_pem.as_deref(),
        cfg.tls_fingerprint_sha256.as_deref(),
    )
    .map_err(StreamError::Tls)?;

    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| StreamError::Upload(e.to_string()))?;

    upload_file_with_client(file_path, &parsed, &cfg.upload_token, &client).await
}

pub async fn upload_file_with_client(
    file_path: &Path,
    upload_url: &Url,
    upload_token: &str,
    client: &reqwest::Client,
) -> Result<CdiUploadResult, StreamError> {
    if upload_token.trim().is_empty() {
        return Err(StreamError::Upload("upload_token is required".to_string()));
    }
    let file = File::open(file_path).await?;
    let meta = file.metadata().await?;
    let total_bytes = meta.len();
    let stream = ReaderStream::with_capacity(file, CDI_STREAM_CHUNK_BYTES);
    let body = Body::wrap_stream(stream);

    let resp = client
        .post(upload_url.as_str())
        .bearer_auth(upload_token)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(reqwest::header::CONTENT_LENGTH, total_bytes)
        .body(body)
        .send()
        .await
        .map_err(|e| StreamError::Upload(e.to_string()))?;

    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        let msg = resp.text().await.unwrap_or_default();
        return Err(StreamError::Upload(format!(
            "cdi upload failed with status {status}: {}",
            msg.trim()
        )));
    }
    Ok(CdiUploadResult {
        status_code: status,
        bytes_uploaded: total_bytes,
    })
}
