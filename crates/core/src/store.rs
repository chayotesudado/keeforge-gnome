//! Loading and saving the database file.
use crate::{
    kdbx::{CompositeKey, Error},
    vault::Vault,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

const KEEP_BACKUPS: usize = 10;

/// An unlocked database and the file it belongs to. Cheap to clone; an edit makes a new one.
#[derive(Clone)]
pub struct Store {
    pub path: PathBuf,
    pub vault: Arc<Vault>,
    key: CompositeKey,
    /// What the file held when it was last read or written.
    digest: [u8; 32],
}

impl Store {
    pub fn open(path: &Path, key: CompositeKey) -> Result<Self, Error> {
        let data = fs::read(path)?;
        let vault = Arc::new(Vault::read(&data, &key)?);
        Ok(Store { path: path.into(), vault, key, digest: Sha256::digest(&data).into() })
    }

    /// Writes a new database, over whatever the file held: the file dialog has already asked.
    pub fn create(path: &Path, name: &str, key: CompositeKey) -> Result<Self, Error> {
        let vault = Vault::create(name);
        let data = vault.db.write(&key)?;
        replace(path, &data)?;
        Ok(Store { path: path.into(), vault: Arc::new(vault), key, digest: Sha256::digest(&data).into() })
    }

    /// Whether the file differs from what this store holds.
    pub fn changed_on_disk(&self) -> bool {
        fs::read(&self.path).is_ok_and(|d| <[u8; 32]>::from(Sha256::digest(d)) != self.digest)
    }

    /// Applies one edit and saves it. Nothing is ever kept unsaved, so when
    /// another program changed the file, the edit is applied to its newest
    /// contents and neither side's changes are lost.
    pub fn commit<T>(&self, backups: Option<&Path>, edit: impl FnOnce(&mut Vault) -> Result<T, Error>) -> Result<(Self, T), Error> {
        if self.vault.is_read_only() {
            return Err(Error::ReadOnly);
        }
        let current = fs::read(&self.path)?;
        let mut vault = if <[u8; 32]>::from(Sha256::digest(&current)) == self.digest {
            (*self.vault).clone()
        } else {
            Vault::read(&current, &self.key)?
        };
        let result = edit(&mut vault)?;
        let data = vault.db.write(&self.key)?;
        if let Some(dir) = backups {
            backup(dir, &self.path, &current)?;
        }
        if fs::read(&self.path)? != current {
            return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::Other, "The file is being changed by another program. Try again.")));
        }
        replace(&self.path, &data)?;
        let store = Store { path: self.path.clone(), vault: Arc::new(vault), key: self.key.clone(), digest: Sha256::digest(&data).into() };
        Ok((store, result))
    }
}

/// Replaces the file in one step where the folder allows it, so a crash leaves the old or the new file.
fn replace(path: &Path, data: &[u8]) -> Result<(), Error> {
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.into());
    // Renaming would also replace a file that someone made read-only on purpose.
    if let Err(e) = fs::OpenOptions::new().append(true).open(&target) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    // A random name: one left over from a crash must not be in the way, and neither may another
    // save. The process ID would not do, as it is always the same in a Flatpak.
    let temp = target.with_file_name(format!(".keeforge-{:016x}.tmp", rand::random::<u64>()));
    let staged = (|| -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
        f.write_all(data)?;
        if let Ok(m) = fs::metadata(&target) {
            f.set_permissions(m.permissions())?;
        }
        f.sync_all()?;
        fs::rename(&temp, &target)?;
        // Makes the rename itself durable; not every file system supports it.
        if let Some(dir) = target.parent().and_then(|d| fs::File::open(d).ok()) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    let Err(error) = staged else { return Ok(()) };
    let _ = fs::remove_file(&temp);
    // Only a folder that takes no new files, as with some portals, is written in place, and
    // the backup covers a crash there. After any other error, such as a full disk, writing in
    // place would destroy the file.
    if !matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EROFS | libc::EXDEV | libc::ENOTSUP)) {
        return Err(error.into());
    }
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).open(&target)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn backup(dir: &Path, path: &Path, data: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let mut stem = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    // The database's name may already be as long as a file name can be.
    stem.truncate((0..=100).rev().find(|n| stem.is_char_boundary(*n)).unwrap_or(0));
    // Databases can share a file name, so the path is part of the backup's name.
    let id: String = Sha256::digest(path.as_os_str().as_encoded_bytes())[..4].iter().map(|b| format!("{b:02x}")).collect();
    let prefix = format!("{stem}-{id}-");
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join(format!("{prefix}{nanos:020}.kdbx")))?;
    f.write_all(data)?;
    f.sync_all()?;
    let mut old: Vec<_> = fs::read_dir(dir)?.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&prefix)).map(|e| e.path()).collect();
    old.sort();
    for p in &old[..old.len().saturating_sub(KEEP_BACKUPS)] {
        let _ = fs::remove_file(p);
    }
    Ok(())
}

impl Store {
    /// The file's newest contents, or `None` when nothing else changed it.
    pub fn reload(&self) -> Result<Option<Self>, Error> {
        if !self.changed_on_disk() {
            return Ok(None);
        }
        Store::open(&self.path, self.key.clone()).map(Some)
    }
}
