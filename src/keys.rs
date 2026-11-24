//! File-backed identity keys with `0600` permissions and atomic replacement.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use iroh::SecretKey;

/// Loads a 32-byte raw ed25519 secret from `dir/file_name`, generating and persisting one when the
/// file does not exist yet.
pub fn load_or_generate_key(dir: &Path, file_name: &str) -> Result<SecretKey> {
    fs::create_dir_all(dir).with_context(|| format!("creating key directory {}", dir.display()))?;
    let path = dir.join(file_name);
    match fs::read(&path) {
        Ok(bytes) => {
            if bytes.len() != 32 {
                bail!(
                    "{} must hold exactly 32 raw bytes, found {}",
                    path.display(),
                    bytes.len()
                );
            }
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&bytes);
            Ok(SecretKey::from_bytes(&raw))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            write_atomic_0600(&path, &key.to_bytes())?;
            Ok(key)
        }
        Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
    }
}

/// Writes `data` through `<path>.tmp` + rename so a crash can never leave a half-written key or
/// allowlist, and restricts the result to owner read/write on unix.
pub fn write_atomic_0600(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file =
            fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}
