//! Local inputs to attachment, upload and import workflows.
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::Path;

pub const FOLDER: &str = "Drop individual files. Folders cannot be dropped.";
pub const NOT_FILE: &str = "Use a regular file instead of a link or special file.";

fn regular(meta: Metadata) -> io::Result<Metadata> {
    if meta.is_file() { return Ok(meta); }
    Err(io::Error::new(io::ErrorKind::InvalidInput, if meta.is_dir() { FOLDER } else { NOT_FILE }))
}

pub fn metadata(path: &Path) -> io::Result<Metadata> {
    let meta = regular(fs::symlink_metadata(path)?)?;
    Ok(meta)
}

/// Check the path before opening (including non-regular inputs such as pipes), then check the
/// open handle before reading.
pub fn open(path: &Path) -> io::Result<(File, Metadata)> {
    {
        metadata(path)?;
        let mut options = OpenOptions::new();
        options.read(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        let meta = regular(file.metadata()?)?;
        Ok((file, meta))
    }
}

#[cfg(test)]
fn name_surrogate(tag: u32) -> bool {
    // The name-surrogate bit covers symlinks, mount points and other redirecting tags.
    tag & 0x2000_0000 != 0
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_name_surrogate_reparse_tags_redirect_the_path() {
        let (symlink, mount_point, lx_symlink) = (0xa000_000c, 0xa000_0003, 0xa000_001d);
        let (cloud, cloud_variant, dedup) = (0x9000_001a, 0x9000_f01a, 0x8000_0013);
        for tag in [symlink, mount_point, lx_symlink, 0x2000_1234] {
            assert!(name_surrogate(tag), "{tag:#x}");
        }
        for tag in [0, cloud, cloud_variant, dedup] {
            assert!(!name_surrogate(tag), "{tag:#x}");
        }
    }
}
