use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::MigratorError;
use crate::job::MigrationJob;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn has_forbidden_url_component(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('#') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    for key in ["token=", "secret=", "password=", "apikey=", "api_key="] {
        if lower.contains(key) {
            return true;
        }
    }
    if let Some((scheme, after_scheme)) = trimmed.split_once("://") {
        let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
        if authority.contains('@') {
            return true;
        }
        if let Some((_, query)) = after_scheme.split_once('?') {
            if scheme == "nbd+unix"
                && !query.contains('&')
                && query.starts_with("socket=")
                && !query.contains('@')
            {
                return false;
            }
            return true;
        }
    } else if trimmed.contains('?') {
        return true;
    }
    false
}

fn validate_checkpoint_secret_free(job: &MigrationJob) -> Result<(), MigratorError> {
    if let Some(ep) = job.source_endpoint.as_deref() {
        if has_forbidden_url_component(ep) {
            return Err(MigratorError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "checkpoint contains forbidden credential or query component",
            )));
        }
    }
    for disk in &job.disks {
        if has_forbidden_url_component(&disk.source_uri) {
            return Err(MigratorError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "checkpoint contains forbidden credential or query component",
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CheckpointStore {
    dir: PathBuf,
}

impl CheckpointStore {
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, MigratorError> {
        let path = dir.as_ref().to_path_buf();
        fs::create_dir_all(&path)?;
        Ok(Self { dir: path })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn job_path(&self, id: &str) -> Result<PathBuf, MigratorError> {
        if id.is_empty()
            || id.contains('/')
            || id.contains('\\')
            || id.contains("..")
            || id.starts_with('.')
        {
            return Err(MigratorError::InvalidJobId(id.to_string()));
        }
        Ok(self.dir.join(format!("{id}.json")))
    }

    pub fn save(&self, job: &MigrationJob) -> Result<(), MigratorError> {
        validate_checkpoint_secret_free(job)?;
        let target = self.job_path(&job.id)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{}.json.tmp.{}.{}", job.id, std::process::id(), seq);
        let tmp_path = self.dir.join(tmp_name);
        let payload = serde_json::to_vec_pretty(job)?;
        {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &target)?;
        Ok(())
    }

    pub fn load(&self, id: &str) -> Result<MigrationJob, MigratorError> {
        let path = self.job_path(id)?;
        if !path.exists() {
            return Err(MigratorError::CheckpointNotFound(id.to_string()));
        }
        let bytes = fs::read(&path)?;
        let job = serde_json::from_slice(&bytes)?;
        Ok(job)
    }

    pub fn list(&self) -> Result<Vec<MigrationJob>, MigratorError> {
        let mut jobs = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let bytes = fs::read(&path)?;
            let job: MigrationJob = serde_json::from_slice(&bytes)?;
            jobs.push(job);
        }
        jobs.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(jobs)
    }

    pub fn delete(&self, id: &str) -> Result<(), MigratorError> {
        let path = self.job_path(id)?;
        if !path.exists() {
            return Err(MigratorError::CheckpointNotFound(id.to_string()));
        }
        fs::remove_file(path)?;
        Ok(())
    }
}
