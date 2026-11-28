// ── lock: advisory file locks ──

use std::fs::{File, OpenOptions};
use std::path::Path;

use anyhow::{Context, Result};

use super::fs::{create_private_dir_all, file_identity, handle_file_identity};
#[cfg(windows)]
use super::platform::FILE_FLAG_OPEN_REPARSE_POINT;
use super::platform::is_reparse_point;

/// Advisory exclusive lock on a file. Held for the lifetime of the value.
pub struct FileLock {
    file: File,
}

/// Open an existing lock file without following a symlink/reparse point.
pub(crate) fn open_lock_file(path: &Path) -> Result<File> {
    let mut create = OpenOptions::new();
    create.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        create.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    match create.open(path) {
        Ok(file) => return Ok(file),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(err).with_context(|| format!("creating lock {}", path.display()));
        }
    }

    let mut open = OpenOptions::new();
    open.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = open
        .open(path)
        .with_context(|| format!("opening lock {}", path.display()))?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        anyhow::bail!("refusing symlinked/reparse lock file {}", path.display());
    }
    Ok(file)
}

impl FileLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        let file = open_lock_file(path)?;
        file.lock()
            .with_context(|| format!("locking {}", path.display()))?;
        Ok(Self { file })
    }

    pub fn try_acquire(path: &Path) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        // The lock must protect the name, not an unlinked inode: a holder that
        // opened the previous file can be replaced while another process waits.
        // Re-open and retry when the descriptor no longer matches the path.
        // Bounded so a writer that recreates the name forever fails closed.
        const ATTEMPTS: usize = 8;
        for _ in 0..ATTEMPTS {
            // The idle sentinel can be unlinked between `create_new` returning
            // `AlreadyExists` and the fallback open. That is a retryable race,
            // not a broken lock file.
            let file = match open_lock_file(path) {
                Ok(file) => file,
                Err(err) if crate::util::is_not_found(&err) => continue,
                Err(err) => return Err(err),
            };
            loop {
                match file.try_lock() {
                    Ok(()) => break,
                    // A signal from an unrelated child can interrupt the syscall.
                    Err(std::fs::TryLockError::Error(err))
                        if err.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    // Contention (or an unsupported lock): fail closed as "in use".
                    Err(_) => return Ok(None),
                }
            }
            if lock_path_matches(&file, path)? {
                return Ok(Some(Self { file }));
            }
            // `drop(file)` releases the lock on the orphaned descriptor and the
            // next attempt opens whatever now owns the name (creating it if the
            // name was removed).
        }
        Ok(None)
    }
}

/// Is the locked descriptor still the file the path names?
fn lock_path_matches(file: &File, path: &Path) -> Result<bool> {
    let held = handle_file_identity(file);
    let current = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting lock {}", path.display()));
        }
    };
    if current.file_type().is_symlink() || is_reparse_point(&current) {
        return Ok(false);
    }
    Ok(held.is_some() && held == file_identity(path, &current))
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn lock_identity_distinguishes_a_replaced_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(".lock-job");
        fs::write(&path, b"")?;
        let file = open_lock_file(&path)?;
        assert!(lock_path_matches(&file, &path)?);
        #[cfg(unix)]
        {
            fs::remove_file(&path)?;
            fs::write(&path, b"")?;
            assert!(
                !lock_path_matches(&file, &path)?,
                "a recreated name is a different inode"
            );
            fs::remove_file(&path)?;
            assert!(
                !lock_path_matches(&file, &path)?,
                "an unlinked name is gone"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn try_acquire_replaces_an_unlinked_lock_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(".lock-job");
        let first = FileLock::try_acquire(&path)?.expect("first acquisition");
        fs::remove_file(&path)?;
        let second = FileLock::try_acquire(&path)?.expect("a new inode is lockable");
        drop(second);
        drop(first);
        Ok(())
    }
}
