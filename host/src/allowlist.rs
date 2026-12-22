//! Persistent set of authorized peer endpoint ids (`authorized_devices.json`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use iroh::EndpointId;

use auctra_iroh::keys::write_atomic_0600;

#[derive(Clone)]
pub struct Allowlist {
    path: Arc<PathBuf>,
    inner: Arc<Mutex<HashSet<EndpointId>>>,
}

impl Allowlist {
    /// Loads the allowlist file. A missing file yields an empty allowlist; a malformed one is fatal
    /// so a corrupt file can never silently authorize or de-authorize devices.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let mut set = HashSet::new();
        match std::fs::read(&path) {
            Ok(bytes) => {
                let ids: Vec<String> = serde_json::from_slice(&bytes)
                    .with_context(|| format!("parsing allowlist {}", path.display()))?;
                for id in ids {
                    let parsed = EndpointId::from_z32(id.trim()).map_err(|err| {
                        anyhow::anyhow!("invalid endpoint id in allowlist: {err}")
                    })?;
                    set.insert(parsed);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
        }
        Ok(Self {
            path: Arc::new(path),
            inner: Arc::new(Mutex::new(set)),
        })
    }

    pub fn contains(&self, id: &EndpointId) -> bool {
        self.inner.lock().unwrap().contains(id)
    }

    pub fn ids(&self) -> Vec<EndpointId> {
        self.inner.lock().unwrap().iter().copied().collect()
    }

    pub fn insert(&self, id: EndpointId) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.insert(id);
        persist(&self.path, &guard)
    }

    /// Returns whether the id was present.
    pub fn remove(&self, id: &EndpointId) -> Result<bool> {
        let mut guard = self.inner.lock().unwrap();
        let removed = guard.remove(id);
        if removed {
            persist(&self.path, &guard)?;
        }
        Ok(removed)
    }
}

fn persist(path: &Path, set: &HashSet<EndpointId>) -> Result<()> {
    let mut ids: Vec<String> = set.iter().map(|id| id.to_z32()).collect();
    ids.sort();
    let body = serde_json::to_vec_pretty(&ids)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_atomic_0600(path, &body)
}
