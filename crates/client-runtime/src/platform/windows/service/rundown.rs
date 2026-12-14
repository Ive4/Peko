use super::{application_capture::wfp::Filters, security};
use anyhow::{Context, Result, ensure};
use peko_client_core::config::atomic_write;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

fn path() -> Result<PathBuf> {
    // The service installation directory can be replaced or removed while
    // BFE is still running down a crashed service's dynamic session.
    Ok(security::program_files()?.join("Peko Capture Rundown"))
}

fn read(path: &Path) -> Result<Option<Uuid>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Cannot read Windows capture rundown"),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "Invalid Windows capture rundown file"
    );
    let mut bytes = Vec::with_capacity(16);
    file.take(17).read_to_end(&mut bytes)?;
    let generation = Uuid::from_slice(&bytes).context("Invalid Windows capture rundown")?;
    ensure!(!generation.is_nil(), "Missing Windows capture generation");
    Ok(Some(generation))
}

pub(crate) fn pending() -> Result<Option<Uuid>> {
    read(&path()?)
}

pub(super) struct Rundown {
    path: PathBuf,
    generation: Uuid,
}

impl Rundown {
    pub(super) fn begin(generation: Uuid) -> Result<Self> {
        let marker = Self::begin_at(path()?, generation)?;
        security::protect(&marker.path, true)?;
        Ok(marker)
    }

    fn begin_at(path: PathBuf, generation: Uuid) -> Result<Self> {
        ensure!(
            read(&path)?.is_none(),
            "Previous Windows capture rundown is pending"
        );
        ensure!(!generation.is_nil(), "Missing Windows capture generation");
        atomic_write(&path, generation.as_bytes())?;
        Ok(Self { path, generation })
    }

    pub(super) fn closed(self) -> Result<()> {
        ensure!(
            read(&self.path)? == Some(self.generation),
            "Windows capture rundown generation changed"
        );
        fs::remove_file(self.path).context("Cannot clear Windows capture rundown")
    }
}

pub(super) fn recover(generation: Uuid) -> Result<()> {
    recover_at(&path()?, generation, Filters::prove_absent)
}

fn recover_at(path: &Path, generation: Uuid, prove: impl FnOnce() -> Result<()>) -> Result<()> {
    let pending = read(path)?;
    ensure!(
        !generation.is_nil() && pending.is_none_or(|pending| pending == generation),
        "Windows capture rundown generation changed"
    );
    prove()?;
    if pending.is_some() {
        Rundown {
            path: path.into(),
            generation,
        }
        .closed()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_capture_windows_restart_preserves_fence_until_verified_absent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rundown");
        let generation = Uuid::new_v4();
        let original = Rundown::begin_at(path.clone(), generation).unwrap();
        drop(original); // Lost process or bridge. RAII must leave the durable fence.

        assert_eq!(read(&path).unwrap(), Some(generation));
        assert!(Rundown::begin_at(path.clone(), Uuid::new_v4()).is_err());
        assert!(recover_at(&path, Uuid::new_v4(), || panic!("wrong generation")).is_err());
        assert!(
            recover_at(&path, generation, || anyhow::bail!(
                "BFE still owns filters"
            ))
            .is_err()
        );
        assert_eq!(read(&path).unwrap(), Some(generation));
        recover_at(&path, generation, || Ok(())).unwrap();
        assert_eq!(read(&path).unwrap(), None);
    }
}
