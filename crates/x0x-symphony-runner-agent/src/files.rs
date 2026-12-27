//! Small files of ours, each replaced as a whole.

use std::{io::Write as _, path::Path};

use serde::{de::DeserializeOwned, Serialize};

use crate::{Error, Result};

/// What a file of ours holds, or the default as long as there is none.
///
/// # Errors
///
/// Returns an error when the file is there and cannot be read or understood.
pub fn load<T: DeserializeOwned + Default>(file: &Path) -> Result<T> {
    match std::fs::read(file) {
        Ok(text) => serde_json::from_slice(&text).map_err(|error| {
            Error::config(
                file.display().to_string(),
                format!("cannot be read: {error}"),
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(Error::io(file, error)),
    }
}

/// Write a file that [`load`] reads.
///
/// # Errors
///
/// Returns an error when it cannot be written. The old one is still there then.
pub fn save(file: &Path, what: &impl Serialize) -> Result<()> {
    serde_json::to_vec_pretty(what)
        .map_err(std::io::Error::from)
        .and_then(|text| write(file, &text))
        .map_err(|error| Error::io(file, error))
}

/// Replace a file, whole or not at all. Only its owner can read it.
pub(crate) fn write(file: &Path, text: &[u8]) -> std::io::Result<()> {
    let folder = file.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(folder)?;
    let mut new = tempfile::NamedTempFile::new_in(folder)?;
    new.write_all(text)?;
    new.persist(file)?;
    Ok(())
}
