use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::MigratorError;

#[derive(Debug, Clone, Default)]
pub struct StreamingSha256 {
    hasher: Sha256,
}

impl StreamingSha256 {
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    pub fn finalize_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_reader<R: Read>(mut reader: R) -> Result<String, MigratorError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_file(path: impl AsRef<Path>) -> Result<String, MigratorError> {
    let file = File::open(path)?;
    sha256_reader(BufReader::new(file))
}

pub fn verify_sha256(expected: &str, actual: &str) -> Result<(), MigratorError> {
    let exp = expected.trim().to_ascii_lowercase();
    let act = actual.trim().to_ascii_lowercase();
    if exp != act {
        return Err(MigratorError::ChecksumMismatch {
            expected: exp,
            actual: act,
        });
    }
    Ok(())
}
