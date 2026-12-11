//! SigmaOS-cpio — cpio(1)-compatible `newc` archive reader and writer.
//!
//! Implements the SVR4 `newc` ASCII-hex format used by GNU cpio and the
//! Debian archive toolchain: 110-byte headers (`070701` magic), 4-byte
//! name/data alignment, `TRAILER!!!` terminator, and filesystem metadata
//! (mode, uid, gid, mtime, nlink, dev/rdev numbers).
//!
//! Part of the SigmaOS multi-repository component ecosystem. This crate
//! declares its interface in `COMPONENT.toml` (`provides` / `depends_on`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// I/O failure.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// Malformed archive data.
    #[error("malformed cpio archive: {0}")]
    Malformed(&'static str),
    /// Unsupported archive format magic.
    #[error("unsupported cpio format magic: {0}")]
    BadMagic(String),
    /// Invalid command-line usage.
    #[error("{0}")]
    Usage(String),
}

/// Result alias for component operations.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// newc header field count and layout.
const HEADER_LEN: usize = 110;
const MAGIC: &str = "070701";
const TRAILER: &str = "TRAILER!!!";

/// A single archive member (header + optional file data).
#[derive(Debug, Clone)]
pub struct Entry {
    /// Inode number.
    pub ino: u32,
    /// Permission bits + file type (st_mode).
    pub mode: u32,
    /// User id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Modification time (seconds since epoch).
    pub mtime: u32,
    /// File size in bytes (0 for non-regular files).
    pub filesize: u64,
    /// Device major (filesystem containing the file).
    pub devmajor: u32,
    /// Device minor.
    pub devminor: u32,
    /// Device major for special files.
    pub rdevmajor: u32,
    /// Device minor for special files.
    pub rdevminor: u32,
    /// Member name (no trailing NUL).
    pub name: String,
    /// File contents (empty for non-regular files).
    pub data: Vec<u8>,
}

impl Entry {
    /// Whether this entry is a directory (name ends with `/` or mode says so).
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/') || (self.mode & 0o170000) == 0o040000
    }

    /// Whether this entry is a symlink.
    pub fn is_symlink(&self) -> bool {
        (self.mode & 0o170000) == 0o120000
    }

    /// Whether this entry is a regular file.
    pub fn is_file(&self) -> bool {
        (self.mode & 0o170000) == 0o100000 || (!self.is_dir() && !self.is_symlink() && self.filesize > 0)
    }
}

fn pad4(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn hex_field(v: u64) -> String {
    format!("{:08x}", v)
}

/// Parse the fixed 110-byte newc header into 13 hex fields + magic.
pub fn parse_header(hdr: &[u8]) -> ComponentResult<[u32; 13]> {
    if hdr.len() < HEADER_LEN {
        return Err(ComponentError::Malformed("short header"));
    }
    let magic = std::str::from_utf8(&hdr[0..6]).map_err(|_| ComponentError::Malformed("bad magic"))?;
    if magic != MAGIC {
        return Err(ComponentError::BadMagic(magic.to_string()));
    }
    let mut fields = [0u32; 13];
    for (i, f) in fields.iter_mut().enumerate() {
        let s = std::str::from_utf8(&hdr[6 + i * 8..6 + (i + 1) * 8])
            .map_err(|_| ComponentError::Malformed("non-hex header field"))?;
        *f = u32::from_str_radix(s, 16)
            .map_err(|_| ComponentError::Malformed("non-hex header field"))?;
    }
    Ok(fields)
}

/// Read all entries from a newc archive stream.
pub fn read_archive<R: Read>(mut r: R) -> ComponentResult<Vec<Entry>> {
    let mut entries = Vec::new();
    loop {
        let mut hdr = [0u8; HEADER_LEN];
        match r.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
        let f = parse_header(&hdr)?;
        // name: NUL-terminated, padded to 4
        let mut name = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            r.read_exact(&mut byte)?;
            if byte[0] == 0 {
                break;
            }
            name.push(byte[0]);
        }
        let name_len = name.len() + 1; // include NUL
        for _ in 0..pad4(name_len) {
            r.read_exact(&mut byte)?;
        }
        let filesize = f[6] as u64;
        let mut data = vec![0u8; filesize as usize];
        r.read_exact(&mut data)?;
        for _ in 0..pad4(filesize as usize) {
            r.read_exact(&mut byte)?;
        }
        let name_str = String::from_utf8_lossy(&name).into_owned();
        if name_str == TRAILER {
            break;
        }
        entries.push(Entry {
            ino: f[0],
            mode: f[1],
            uid: f[2],
            gid: f[3],
            nlink: f[4],
            mtime: f[5],
            filesize,
            devmajor: f[7],
            devminor: f[8],
            rdevmajor: f[9],
            rdevminor: f[10],
            name: name_str,
            data,
        });
    }
    Ok(entries)
}

/// Serialise entries to newc format, appending the TRAILER!!! record.
pub fn write_archive<W: Write>(mut w: W, entries: &[Entry]) -> ComponentResult<()> {
    for e in entries {
        write_single(&mut w, e)?;
    }
    // TRAILER!!! record
    let t = Entry {
        ino: 0, mode: 0, uid: 0, gid: 0, nlink: 1, mtime: 0,
        filesize: 0, devmajor: 0, devminor: 0, rdevmajor: 0, rdevminor: 0,
        name: TRAILER.to_string(), data: Vec::new(),
    };
    write_single(&mut w, &t)?;
    Ok(())
}

fn write_single<W: Write>(w: &mut W, e: &Entry) -> ComponentResult<()> {
    // newc: magic + 13 hex fields —
    // ino mode uid gid nlink mtime filesize devmajor devminor rdevmajor
    // rdevminor namesize check
    let fields = [
        e.ino, e.mode, e.uid, e.gid, e.nlink, e.mtime,
        (e.filesize & 0xffff_ffff) as u32, e.devmajor, e.devminor,
        e.rdevmajor, e.rdevminor, (e.name.len() + 1) as u32, 0,
    ];
    let mut hdr = String::with_capacity(HEADER_LEN);
    hdr.push_str(MAGIC);
    for f in &fields {
        hdr.push_str(&hex_field(*f as u64));
    }
    debug_assert_eq!(hdr.len(), HEADER_LEN);
    w.write_all(hdr.as_bytes())?;
    w.write_all(e.name.as_bytes())?;
    w.write_all(&[0])?;
    for _ in 0..pad4(e.name.len() + 1) {
        w.write_all(&[0])?;
    }
    w.write_all(&e.data)?;
    for _ in 0..pad4(e.data.len()) {
        w.write_all(&[0])?;
    }
    Ok(())
}

/// Build an [`Entry`] from a filesystem path (regular file or directory).
pub fn entry_from_path(path: &Path, archive_name: &str) -> ComponentResult<Entry> {
    let md = fs::symlink_metadata(path)?;
    let ft = md.file_type();
    let mode = if ft.is_dir() {
        0o040755
    } else if ft.is_symlink() {
        0o120777
    } else {
        // Preserve permission bits.
        use std::os::unix::fs::PermissionsExt;
        0o100000 | (md.permissions().mode() & 0o7777)
    };
    let mut name = archive_name.trim_end_matches('/').to_string();
    if ft.is_dir() && !name.ends_with('/') {
        name.push('/');
    }
    let data = if ft.is_file() {
        fs::read(path)?
    } else if ft.is_symlink() {
        fs::read_link(path)?.to_string_lossy().into_owned().into_bytes()
    } else {
        Vec::new()
    };
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    Ok(Entry {
        ino: 0,
        mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime,
        filesize: data.len() as u64,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        name,
        data,
    })
}

/// Recursively collect entries under `root` for archive creation.
/// `strip_prefix` is removed from stored names (cpio -o stores paths
/// relative to cwd; callers pass names as given).
pub fn collect_tree(root: &Path, strip: &Path) -> ComponentResult<Vec<Entry>> {
    let mut out = Vec::new();
    collect_into(root, strip, &mut out)?;
    Ok(out)
}

fn collect_into(path: &Path, strip: &Path, out: &mut Vec<Entry>) -> ComponentResult<()> {
    let rel = path.strip_prefix(strip).unwrap_or(path);
    let name = if rel.as_os_str().is_empty() {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".".to_string())
    } else {
        rel.to_string_lossy().into_owned()
    };
    let e = entry_from_path(path, &name)?;
    let is_dir = e.is_dir();
    out.push(e);
    if is_dir {
        for ent in fs::read_dir(path)? {
            let child = ent?.path();
            collect_into(&child, strip, out)?;
        }
    }
    Ok(())
}

/// Extract entries under `dest`. Absolute paths and `..` components are
/// refused unless `allow_absolute` (mirroring cpio's safe default of
/// stripping leading `/`).
pub fn extract_archive(entries: &[Entry], dest: &Path, allow_absolute: bool) -> ComponentResult<()> {
    for e in entries {
        if e.name == TRAILER {
            continue;
        }
        let rel = sanitize_name(&e.name, allow_absolute)?;
        let target = dest.join(&rel);
        if e.is_dir() {
            fs::create_dir_all(&target)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(e.mode & 0o7777));
            }
        } else if e.is_symlink() {
            if target.exists() || target.symlink_metadata().is_ok() {
                fs::remove_file(&target)?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(
                String::from_utf8_lossy(&e.data).into_owned(),
                &target,
            )?;
        } else if e.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, &e.data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(e.mode & 0o7777));
            }
        }
    }
    Ok(())
}

fn sanitize_name(name: &str, allow_absolute: bool) -> ComponentResult<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() && !allow_absolute {
        // cpio strips the leading slash by default.
        let stripped = name.trim_start_matches('/');
        return Ok(PathBuf::from(stripped));
    }
    for c in p.components() {
        if matches!(c, std::path::Component::ParentDir) {
            return Err(ComponentError::Usage(format!(
                "archive member escapes destination: {name}"
            )));
        }
    }
    Ok(p.to_path_buf())
}
