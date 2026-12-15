//! SigmaOS-cpio — archive tool engine.
//!
//! Faithful port of the cpio copy-in/copy-out/copy-pass engine covering
//! the `newc`, `crc`, `odc`, `bin`, `hpodc`, `hpbin`, `tar` and `ustar`
//! formats, deferred hard-link handling, delayed permission fixups,
//! sparse output and byte/halfword swapping.
//!
//! Part of the SigmaOS multi-repository component ecosystem. This crate
//! declares its interface in `COMPONENT.toml` (`provides` / `depends_on`).

#![allow(missing_docs)]

pub mod ffi;

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/* ------------------------------------------------------------------ */
/* Diagnostics                                                         */
/* ------------------------------------------------------------------ */

static PROG: std::sync::RwLock<Vec<u8>> = std::sync::RwLock::new(Vec::new());
static UTF8_LOCALE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static EXIT_STATUS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Process exit status accumulated from ERROR-level diagnostics.
/// Mirrors cpio's `exit_status` (set by the ERROR macro only).
pub fn exit_status() -> i32 {
    EXIT_STATUS.load(std::sync::atomic::Ordering::Relaxed)
}

fn mark_failed() {
    EXIT_STATUS.store(2, std::sync::atomic::Ordering::Relaxed);
}

/// Set the program name used in diagnostics. `arg0` is argv[0]
/// verbatim; `--program-name` overrides it (also verbatim).
pub fn set_program_name(name: &[u8]) {
    if let Ok(mut p) = PROG.write() {
        *p = name.to_vec();
    }
    UTF8_LOCALE.store(utf8_locale(), std::sync::atomic::Ordering::Relaxed);
}

fn prog() -> Vec<u8> {
    PROG.read()
        .map(|p| {
            if p.is_empty() {
                b"cpio".to_vec()
            } else {
                p.clone()
            }
        })
        .unwrap_or_else(|_| b"cpio".to_vec())
}

fn utf8_mode() -> bool {
    UTF8_LOCALE.load(std::sync::atomic::Ordering::Relaxed)
}

fn utf8_locale() -> bool {
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return !(v == "C" || v == "POSIX");
            }
        }
    }
    false
}

fn stdout_write(msg: &[u8]) {
    use std::io::Write as _;
    let _ = std::io::stdout().write_all(msg);
}

fn stderr_write(msg: &[u8]) {
    use std::io::Write as _;
    let mut e = std::io::stderr();
    let _ = e.write_all(msg);
}

/// `error (0, err, fmt, ...)`: "cpio: msg[: strerror]\n".
pub fn error_msg(parts: &[u8]) {
    let mut m = prog();
    m.extend_from_slice(b": ");
    m.extend_from_slice(parts);
    m.push(b'\n');
    stderr_write(&m);
}

pub fn error_errno(msg: &[u8], err: i32) {
    let mut m = prog();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.extend_from_slice(b": ");
    m.extend_from_slice(ffi::strerror(err).as_bytes());
    m.push(b'\n');
    stderr_write(&m);
}

pub fn fatal_errno(msg: &[u8], err: i32) -> ! {
    error_errno(msg, err);
    std::process::exit(2);
}

pub fn fatal(msg: &[u8]) -> ! {
    error_msg(msg);
    std::process::exit(2);
}

/* ------------------------------------------------------------------ */
/* Quoting (quotearg / quotearg_colon / quote)                         */
/* ------------------------------------------------------------------ */

fn is_printable_utf8(bytes: &[u8], i: usize) -> usize {
    // Returns length of a printable UTF-8 sequence starting at i, or 0.
    let b = bytes[i];
    if b < 0x80 {
        return if (0x20..0x7f).contains(&b) { 1 } else { 0 };
    }
    if !utf8_mode() {
        return 0;
    }
    let len = match b {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => return 0,
    };
    if i + len > bytes.len() {
        return 0;
    }
    let seq = &bytes[i..i + len];
    match std::str::from_utf8(seq) {
        Ok(s) => {
            let c = s.chars().next().unwrap();
            // Reject control/format/unassigned-ish scalars.
            if c.is_control() {
                0
            } else {
                len
            }
        }
        Err(_) => 0,
    }
}

fn escape_byte(out: &mut Vec<u8>, b: u8) {
    match b {
        0x07 => out.extend_from_slice(b"\\a"),
        0x08 => out.extend_from_slice(b"\\b"),
        0x0c => out.extend_from_slice(b"\\f"),
        0x0a => out.extend_from_slice(b"\\n"),
        0x0d => out.extend_from_slice(b"\\r"),
        0x09 => out.extend_from_slice(b"\\t"),
        0x0b => out.extend_from_slice(b"\\v"),
        b'\\' => out.extend_from_slice(b"\\\\"),
        _ => {
            out.push(b'\\');
            out.push(b'0' + (b >> 6));
            out.push(b'0' + ((b >> 3) & 7));
            out.push(b'0' + (b & 7));
        }
    }
}

/// quotearg(): escape style. `extra_colon` adds ':' -> "\:" (quotearg_colon).
pub fn quotearg(name: &[u8], extra_colon: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        if b == b':' && extra_colon {
            out.extend_from_slice(b"\\:");
            i += 1;
            continue;
        }
        let plen = is_printable_utf8(name, i);
        if plen > 0 {
            out.extend_from_slice(&name[i..i + plen]);
            i += plen;
            continue;
        }
        escape_byte(&mut out, b);
        i += 1;
    }
    out
}

/// quote(): locale style, always wraps. UTF-8 locale uses ‘’ else ''.
pub fn quote(name: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        let plen = is_printable_utf8(name, i);
        if plen > 0 {
            inner.extend_from_slice(&name[i..i + plen]);
            i += plen;
        } else {
            escape_byte(&mut inner, b);
            i += 1;
        }
    }
    let (l, r): (&[u8], &[u8]) = if utf8_mode() {
        ("‘".as_bytes(), "’".as_bytes())
    } else {
        ("'".as_bytes(), "'".as_bytes())
    };
    let mut out = Vec::new();
    out.extend_from_slice(l);
    out.extend_from_slice(&inner);
    out.extend_from_slice(r);
    out
}

/* ------------------------------------------------------------------ */
/* Numeric helpers                                                     */
/* ------------------------------------------------------------------ */

/// to_ascii: write `v` in base `logbase` digits (0..(1<<logbase)-1),
/// zero-padded on the left, into `where`. Returns true if truncated.
/// `nul` reserves the last digit for NUL.
fn to_ascii(where_: &mut [u8], v: u64, digits: usize, logbase: u32, nul: bool) -> bool {
    const CODETAB: &[u8; 16] = b"0123456789ABCDEF";
    let mut digits = digits;
    let mut v = v;
    if nul {
        digits -= 1;
        where_[digits] = 0;
    }
    while digits > 0 {
        digits -= 1;
        where_[digits] = CODETAB[(v & ((1u64 << logbase) - 1)) as usize];
        v >>= logbase;
    }
    v != 0
}

fn from_ascii(field: &[u8], logbase: u32) -> u64 {
    // Faithful port of cpio's from_ascii (copyin.c): skip leading
    // spaces, stop at NUL or end, warn on malformed digits and overflow.
    const CODETAB: &[u8; 16] = b"0123456789ABCDEF";
    let digs = field.len();
    let mut i = 0usize;
    while i < digs && field[i] == b' ' {
        i += 1;
    }
    if i == digs || field[i] == 0 {
        return 0;
    }
    let mut value: u64 = 0;
    let mut overflow = false;
    loop {
        let c = field[i].to_ascii_uppercase();
        let d = match CODETAB.iter().position(|&x| x == c) {
            Some(d) => d as u64,
            None => {
                malformed_number(field, digs);
                break;
            }
        };
        if (d >> logbase) > 1 {
            malformed_number(field, digs);
            break;
        }
        value = value.wrapping_add(d);
        i += 1;
        if i == digs || field[i] == 0 {
            break;
        }
        overflow |= (value ^ (value.wrapping_shl(logbase) >> logbase)) != 0;
        value = value.wrapping_shl(logbase);
    }
    if overflow {
        // "Archive value %.*s is out of range" — %.*s stops at NUL.
        let mut m = b"Archive value ".to_vec();
        let end = field[..digs].iter().position(|&b| b == 0).unwrap_or(digs);
        m.extend_from_slice(&field[..end]);
        m.extend_from_slice(b" is out of range");
        error_msg(&m);
    }
    value
}

fn malformed_number(field: &[u8], digs: usize) {
    let mut m = b"Malformed number ".to_vec();
    let end = field[..digs].iter().position(|&b| b == 0).unwrap_or(digs);
    m.extend_from_slice(&field[..end]);
    error_msg(&m);
}

fn from_octal(f: &[u8]) -> u64 {
    from_ascii(f, 3)
}

fn from_hex(f: &[u8]) -> u64 {
    from_ascii(f, 4)
}

/* dev_t major/minor (Linux gnu_dev encoding) */
fn gnu_dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfffu64)
}
fn gnu_dev_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & !0xffu64)
}
fn gnu_dev_makedev(maj: u64, min: u64) -> u64 {
    (min & 0xff) | ((maj & 0xfff) << 8) | ((min & !0xffu64) << 12) | ((maj & !0xfffu64) << 32)
}

/* ------------------------------------------------------------------ */
/* File type constants                                                 */
/* ------------------------------------------------------------------ */

pub const CP_IFMT: u32 = 0o170000;
pub const CP_IFREG: u32 = 0o100000;
pub const CP_IFLNK: u32 = 0o120000;
pub const CP_IFSOCK: u32 = 0o140000;
pub const CP_IFBLK: u32 = 0o060000;
pub const CP_IFDIR: u32 = 0o040000;
pub const CP_IFCHR: u32 = 0o020000;
pub const CP_IFIFO: u32 = 0o010000;
pub const CP_IFNWK: u32 = 0o110000;

const S_IRUSR: u32 = 0o400;
const S_IWUSR: u32 = 0o200;
const S_IXUSR: u32 = 0o100;
const S_IRGRP: u32 = 0o040;
const S_IWGRP: u32 = 0o020;
const S_IXGRP: u32 = 0o010;
const S_IROTH: u32 = 0o004;
const S_IWOTH: u32 = 0o002;
const S_IXOTH: u32 = 0o001;
const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_ISVTX: u32 = 0o1000;
const MODE_R: u32 = S_IRUSR | S_IRGRP | S_IROTH;
const MODE_RW: u32 = S_IWUSR | S_IWGRP | S_IWOTH | MODE_R;
const MODE_RWX: u32 = S_IXUSR | S_IXGRP | S_IXOTH | MODE_RW;
const MODE_ALL: u32 = S_ISUID | S_ISGID | S_ISVTX | MODE_RWX;
const MODE_WXUSR: u32 = S_IWUSR | S_IXUSR;

const TRAILER: &[u8] = b"TRAILER!!!";

/* ------------------------------------------------------------------ */
/* Formats                                                             */
/* ------------------------------------------------------------------ */

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fmt {
    Unknown,
    NewAscii,
    CrcAscii,
    OldAscii,
    HpOldAscii,
    Binary,
    HpBinary,
    Tar,
    Ustar,
}

/* ------------------------------------------------------------------ */
/* File header                                                         */
/* ------------------------------------------------------------------ */

#[derive(Clone)]
pub struct FileHdr {
    pub magic: u16,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub mtime: i64,
    pub filesize: i64,
    pub dev_maj: u64,
    pub dev_min: u64,
    pub rdev_maj: u64,
    pub rdev_min: u64,
    pub namesize: usize,
    pub chksum: u32,
    pub name: Vec<u8>,
    pub tar_linkname: Option<Vec<u8>>,
}

impl FileHdr {
    pub fn new() -> Self {
        FileHdr {
            magic: 0,
            ino: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 0,
            mtime: 0,
            filesize: 0,
            dev_maj: 0,
            dev_min: 0,
            rdev_maj: 0,
            rdev_min: 0,
            namesize: 0,
            chksum: 0,
            name: Vec::new(),
            tar_linkname: None,
        }
    }

    pub fn set_name(&mut self, name: &[u8]) {
        self.name = name.to_vec();
        self.namesize = name.len() + 1;
    }
}

impl Default for FileHdr {
    fn default() -> Self {
        Self::new()
    }
}

/* ------------------------------------------------------------------ */
/* Options                                                             */
/* ------------------------------------------------------------------ */

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    CopyIn,
    CopyOut,
    CopyPass,
}

/// CPIO_WARN_* bits.
pub const WARN_TRUNCATE: u32 = 0x01;
pub const WARN_INTERDIR: u32 = 0x02;
pub const WARN_ALL: u32 = u32::MAX;

#[derive(Clone)]
pub struct Opts {
    pub mode: Option<Mode>,
    pub archive_format: Fmt,
    pub io_block_size: usize,
    pub name_end: u8,
    pub copy_matching_files: bool,
    pub archive_name: Option<Vec<u8>>,
    pub input_archive_name: Option<Vec<u8>>,
    pub output_archive_name: Option<Vec<u8>>,
    pub change_directory: Option<Vec<u8>>,
    pub patterns: Vec<Vec<u8>>,
    pub pattern_file: Option<Vec<u8>>,
    pub directory_name: Vec<u8>,
    pub link_flag: bool,
    pub rename_flag: bool,
    pub rename_batch_file: Option<Vec<u8>>,
    pub table_flag: bool,
    pub unconditional_flag: bool,
    pub verbose_flag: bool,
    pub dot_flag: bool,
    pub retain_time_flag: bool,
    pub append_flag: bool,
    pub swap_bytes_flag: bool,
    pub swap_halfwords_flag: bool,
    pub sparse_flag: bool,
    pub quiet_flag: bool,
    pub only_verify_crc_flag: bool,
    pub no_abs_paths_flag: bool,
    pub set_owner_flag: bool,
    pub set_owner: u32,
    pub set_group_flag: bool,
    pub set_group: u32,
    pub no_chown_flag: bool,
    pub create_dir_flag: bool,
    pub numeric_uid: bool,
    pub reset_time_flag: bool,
    pub to_stdout_option: bool,
    pub xstat_is_stat: bool,
    pub renumber_inodes_option: bool,
    pub ignore_devno_option: bool,
    pub ignore_dirnlink_option: bool,
    pub warn_option: u32,
    pub new_media_message: Option<Vec<u8>>,
    pub new_media_message_with_number: Option<Vec<u8>>,
    pub new_media_message_after_number: Option<Vec<u8>>,
    pub rsh_command: Option<Vec<u8>>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            mode: None,
            archive_format: Fmt::Unknown,
            io_block_size: 512,
            name_end: b'\n',
            copy_matching_files: true,
            archive_name: None,
            input_archive_name: None,
            output_archive_name: None,
            change_directory: None,
            patterns: Vec::new(),
            pattern_file: None,
            directory_name: Vec::new(),
            link_flag: false,
            rename_flag: false,
            rename_batch_file: None,
            table_flag: false,
            unconditional_flag: false,
            verbose_flag: false,
            dot_flag: false,
            retain_time_flag: false,
            append_flag: false,
            swap_bytes_flag: false,
            swap_halfwords_flag: false,
            sparse_flag: false,
            quiet_flag: false,
            only_verify_crc_flag: false,
            no_abs_paths_flag: false,
            set_owner_flag: false,
            set_owner: 0,
            set_group_flag: false,
            set_group: 0,
            no_chown_flag: false,
            create_dir_flag: false,
            numeric_uid: false,
            reset_time_flag: false,
            to_stdout_option: false,
            xstat_is_stat: false,
            renumber_inodes_option: false,
            ignore_devno_option: false,
            ignore_dirnlink_option: false,
            warn_option: 0,
            new_media_message: None,
            new_media_message_with_number: None,
            new_media_message_after_number: None,
            rsh_command: None,
        }
    }
}

/* ------------------------------------------------------------------ */
/* Engine                                                              */
/* ------------------------------------------------------------------ */

struct Deferment {
    header: FileHdr,
}

struct InodeVal {
    inode: u64,
    major: u64,
    minor: u64,
    file_name: Vec<u8>,
    trans_inode: u64,
}

struct DelayedStat {
    stat: FileHdr,
    invert_permissions: u32,
}

struct DelayedLink {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mtime: i64,
    target: Vec<u8>,
    source: Vec<u8>,
}

pub struct Engine {
    pub opts: Opts,
    mode: Mode,

    // tape buffers
    input_buffer: Vec<u8>,
    in_pos: usize, // in_buff offset
    input_size: usize,
    output_buffer: Vec<u8>,
    out_pos: usize, // out_buff offset
    output_size: usize,
    input_bytes: u64,
    output_bytes: u64,

    // fd numbers: stdin=0 stdout=1
    archive_des: i32,
    archive_file: Option<File>, // keeps fd open when archive_des >= 0
    input_is_special: bool,
    output_is_special: bool,

    crc: u32,
    crc_i_flag: bool,
    last_header_start: i64,
    newdir_umask: u32,
    current_time_sec: i64,
    current_time_nsec: i64,

    deferments: Vec<Deferment>,
    deferouts: Vec<Deferment>,
    delayed_set_stat: Vec<DelayedStat>,
    delayed_links: Vec<DelayedLink>,
    inode_table: Vec<InodeVal>,
    next_inode: u64,
    reel_number: u32,
    sparse_delayed: i64,
    swapping_hw: bool,
    swapping_b: bool,

    tty_in: Option<File>,
    tty_out: Option<File>,
    rename_in: Option<File>,
    stdin_names: Option<Vec<u8>>,
    stdin_pos: usize,
}

/* ------------------------------------------------------------------ */
/* Construction                                                        */
/* ------------------------------------------------------------------ */

impl Engine {
    /// Create an engine for `mode` with fully processed options.
    pub fn new(opts: Opts, mode: Mode) -> Engine {
        Engine {
            opts,
            mode,
            input_buffer: Vec::new(),
            in_pos: 0,
            input_size: 0,
            output_buffer: Vec::new(),
            out_pos: 0,
            output_size: 0,
            input_bytes: 0,
            output_bytes: 0,
            archive_des: -1,
            archive_file: None,
            input_is_special: false,
            output_is_special: false,
            crc: 0,
            crc_i_flag: false,
            last_header_start: 0,
            newdir_umask: 0,
            current_time_sec: 0,
            current_time_nsec: 0,
            deferments: Vec::new(),
            deferouts: Vec::new(),
            delayed_set_stat: Vec::new(),
            delayed_links: Vec::new(),
            inode_table: Vec::new(),
            next_inode: 0,
            reel_number: 1,
            sparse_delayed: 0,
            swapping_hw: false,
            swapping_b: false,
            tty_in: None,
            tty_out: None,
            rename_in: None,
            stdin_names: None,
            stdin_pos: 0,
        }
    }

    fn io_block(&self) -> usize {
        self.opts.io_block_size.max(1)
    }

    /// Allocate buffers exactly like initialize_buffers().
    fn initialize_buffers(&mut self) {
        let bs = self.io_block();
        let (in_sz, out_sz) = match self.mode {
            Mode::CopyIn => {
                let i = if bs >= 512 { 2 * bs } else { 1024 };
                (i, 512)
            }
            Mode::CopyOut => (512, bs),
            Mode::CopyPass => (512, 512),
        };
        self.input_buffer = vec![0u8; in_sz];
        self.in_pos = 0;
        self.input_size = 0;
        self.input_bytes = 0;
        self.output_buffer = vec![0u8; out_sz];
        self.out_pos = 0;
        self.output_size = 0;
        self.output_bytes = 0;
    }

    /// Run the selected copy function.
    pub fn run(&mut self) {
        self.initialize_buffers();
        if self.mode == Mode::CopyIn && self.opts.archive_format == Fmt::CrcAscii {
            self.crc_i_flag = true;
        }
        // Resolve the archive descriptor like process_args() does:
        // copy-in defaults to stdin (0), copy-out to stdout (1), and an
        // explicit archive name is opened with mode-appropriate flags.
        match self.mode {
            Mode::CopyIn | Mode::CopyOut => {
                if let Some(name) = self.opts.archive_name.clone() {
                    match self.open_archive(&name) {
                        Ok(fd) => self.archive_des = fd,
                        Err(e) => {
                            let err = e.raw_os_error().unwrap_or(0);
                            let mut m = b"Cannot open ".to_vec();
                            m.extend_from_slice(&quotearg(&name, true));
                            fatal_errno(&m, err);
                        }
                    }
                } else {
                    self.archive_des = if self.mode == Mode::CopyIn { 0 } else { 1 };
                }
            }
            Mode::CopyPass => {}
        }
        match self.mode {
            Mode::CopyIn => self.process_copy_in(),
            Mode::CopyOut => self.process_copy_out(),
            Mode::CopyPass => self.process_copy_pass(),
        }
    }
}

/* ------------------------------------------------------------------ */
/* Low-level I/O wrappers (rmtread/rmtwrite/rmtlseek/rmtclose)         */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Byte swapping helpers                                               */
/* ------------------------------------------------------------------ */

fn swahw_array(buf: &mut [u8]) {
    // swap the two halfwords of each 4-byte word
    for w in buf.chunks_exact_mut(4) {
        w.swap(0, 2);
        w.swap(1, 3);
    }
}

fn swab_array(buf: &mut [u8]) {
    for w in buf.chunks_exact_mut(2) {
        w.swap(0, 1);
    }
}

fn buf_all_zeros(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}

/* ------------------------------------------------------------------ */
/* Deferred link / inode / delayed-stat containers                     */
/* ------------------------------------------------------------------ */

impl Deferment {
    fn new(h: &FileHdr) -> Deferment {
        Deferment { header: h.clone() }
    }
}

/* ------------------------------------------------------------------ */
/* Tape/disk buffered I/O                                              */
/* ------------------------------------------------------------------ */

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const ENOSPC: i32 = 28;
const EIO: i32 = 5;
const ENXIO: i32 = 6;

impl Engine {
    /// tape_fill_input_buffer
    fn fill_input(&mut self, fd: i32, num_bytes: usize) {
        self.in_pos = 0;
        let want = num_bytes.min(self.io_block()).min(self.input_buffer.len());
        let mut got = ffi::sys_read(fd, &mut self.input_buffer[..want]);
        if got == 0 && self.input_is_special {
            self.get_next_reel_input(fd);
            got = ffi::sys_read(fd, &mut self.input_buffer[..want]);
        }
        if got < 0 {
            let e = ffi::errno();
            fatal_errno(b"read error", e);
        }
        if got == 0 {
            fatal(b"premature end of file");
        }
        self.input_size = got as usize;
        self.input_bytes += got as u64;
    }

    /// tape_buffered_read
    fn tape_read(&mut self, fd: i32, dst: &mut [u8]) {
        let mut off = 0usize;
        let mut left = dst.len();
        while left > 0 {
            if self.input_size == 0 {
                self.fill_input(fd, self.io_block());
            }
            let n = left.min(self.input_size);
            dst[off..off + n].copy_from_slice(&self.input_buffer[self.in_pos..self.in_pos + n]);
            self.in_pos += n;
            self.input_size -= n;
            off += n;
            left -= n;
        }
    }

    fn tape_read_vec(&mut self, fd: i32, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.tape_read(fd, &mut v);
        v
    }

    /// tape_buffered_peek — returns available bytes (may be < requested).
    fn tape_peek(&mut self, fd: i32, n: usize) -> Vec<u8> {
        while self.input_size < n {
            let append = self.in_pos + self.input_size;
            if append >= self.input_buffer.len() {
                let half = self.input_buffer.len() / 2;
                if self.in_pos < half {
                    break; // cannot slide without losing data
                }
                let blen = self.input_buffer.len();
                self.input_buffer.copy_within(half..blen, 0);
                self.in_pos -= half;
            }
            let append = self.in_pos + self.input_size;
            let room = self.input_buffer.len() - append;
            if room == 0 {
                break;
            }
            let want = self.io_block().min(room);
            let got = ffi::sys_read(fd, &mut self.input_buffer[append..append + want]);
            if got == 0 {
                if self.input_is_special {
                    // C retries via get_next_reel then loops; EOF on the
                    // new medium prompts again.
                    self.get_next_reel_input(fd);
                    continue;
                }
                break;
            }
            if got < 0 {
                let e = ffi::errno();
                fatal_errno(b"read error", e);
            }
            self.input_bytes += got as u64;
            self.input_size += got as usize;
        }
        let got = n.min(self.input_size);
        self.input_buffer[self.in_pos..self.in_pos + got].to_vec()
    }

    /// tape_toss_input — discard bytes; crc counted only in verify mode.
    fn tape_toss(&mut self, fd: i32, num_bytes: u64) {
        let mut left = num_bytes;
        while left > 0 {
            if self.input_size == 0 {
                self.fill_input(fd, self.io_block());
            }
            let n = (left as usize).min(self.input_size);
            if self.crc_i_flag && self.opts.only_verify_crc_flag {
                for k in 0..n {
                    self.crc = self
                        .crc
                        .wrapping_add(self.input_buffer[self.in_pos + k] as u32);
                }
            }
            self.in_pos += n;
            self.input_size -= n;
            left -= n as u64;
        }
    }

    /// tape_skip_padding (copyin.c)
    fn tape_skip_padding_in(&mut self, fd: i32, offset: u64) {
        let pad = match self.opts.archive_format {
            Fmt::CrcAscii | Fmt::NewAscii => (4 - (offset % 4)) % 4,
            Fmt::Binary | Fmt::HpBinary => (2 - (offset % 2)) % 2,
            Fmt::Tar | Fmt::Ustar => (512 - (offset % 512)) % 512,
            _ => 0,
        };
        if pad != 0 {
            self.tape_toss(fd, pad);
        }
    }

    /// tape_empty_output_buffer
    fn tape_empty_output(&mut self, fd: i32) {
        let size = self.output_size;
        let mut buf = self.output_buffer[..size].to_vec();
        if self.opts.swap_halfwords_flag || self.opts.swap_bytes_flag {
            // swap flags are only meaningful on input; copyout rejects them.
            let _ = &mut buf;
        }
        let mut written = ffi::sys_write(fd, &buf);
        if written as usize != size {
            if self.output_is_special
                && (written >= 0 || matches!(ffi::errno(), ENOSPC | EIO | ENXIO))
            {
                // get_next_reel reopens on the same fd; retry the write.
                self.get_next_reel_output(fd);
                written = ffi::sys_write(fd, &buf);
                if written as usize != size {
                    let e = ffi::errno();
                    fatal_errno(b"write error", e);
                }
            } else {
                let e = ffi::errno();
                fatal_errno(b"write error", e);
            }
        }
        self.output_bytes += size as u64;
        self.out_pos = 0;
        self.output_size = 0;
    }

    /// tape_buffered_write
    fn tape_write(&mut self, fd: i32, buf: &[u8]) {
        let mut off = 0usize;
        let mut left = buf.len();
        while left > 0 {
            let space = self.io_block().saturating_sub(self.output_size);
            if space == 0 {
                self.tape_empty_output(fd);
            } else {
                let n = left.min(space);
                let dst = self.out_pos + self.output_size;
                self.output_buffer[dst..dst + n].copy_from_slice(&buf[off..off + n]);
                self.output_size += n;
                off += n;
                left -= n;
            }
        }
    }

    /// tape_pad_output
    fn tape_pad_output(&mut self, fd: i32, offset: u64) {
        let pad = match self.opts.archive_format {
            Fmt::NewAscii | Fmt::CrcAscii => (4 - (offset % 4)) % 4,
            Fmt::Tar | Fmt::Ustar => (512 - (offset % 512)) % 512,
            Fmt::OldAscii | Fmt::HpOldAscii => 0,
            _ => (2 - (offset % 2)) % 2,
        };
        if pad != 0 {
            self.write_nuls(fd, pad, true);
        }
    }

    fn tape_clear_rest_of_block(&mut self, fd: i32) {
        let pad = self.io_block() - self.output_size;
        self.write_nuls(fd, pad as u64, true);
    }

    /// write_nuls_to_file
    fn write_nuls(&mut self, fd: i32, num_bytes: u64, tape: bool) {
        let zeros = [0u8; 512];
        let mut left = num_bytes;
        while left > 0 {
            let n = left.min(512);
            if tape {
                self.tape_write(fd, &zeros[..n as usize]);
            } else {
                self.disk_write(fd, &zeros[..n as usize]);
            }
            left -= n;
        }
    }

    /// disk_fill_input_buffer — 0 ok, 1 EOF, -1 error
    fn disk_fill_input(&mut self, fd: i32, num_bytes: u64) -> i32 {
        self.in_pos = 0;
        let want = (num_bytes as usize).min(512).min(self.input_buffer.len());
        let got = ffi::sys_read(fd, &mut self.input_buffer[..want]);
        if got <= 0 {
            self.input_size = 0;
            return if got == 0 { 1 } else { -1 };
        }
        self.input_size = got as usize;
        self.input_bytes += got as u64;
        0
    }

    /// disk_buffered_write
    fn disk_write(&mut self, fd: i32, buf: &[u8]) {
        let mut off = 0usize;
        let mut left = buf.len();
        while left > 0 {
            let space = 512usize.saturating_sub(self.output_size);
            if space == 0 {
                self.disk_empty_output(fd, false);
            } else {
                let n = left.min(space);
                let dst = self.out_pos + self.output_size;
                self.output_buffer[dst..dst + n].copy_from_slice(&buf[off..off + n]);
                self.output_size += n;
                off += n;
                left -= n;
            }
        }
    }

    /// disk_empty_output_buffer
    fn disk_empty_output(&mut self, fd: i32, flush: bool) {
        let size = self.output_size;
        if self.swapping_hw || self.swapping_b {
            let buf = &mut self.output_buffer[..size];
            if self.swapping_hw {
                let words = size / 4;
                swahw_array(&mut buf[..words * 4]);
                if self.swapping_b {
                    swab_array(&mut buf[..words * 4]);
                }
            } else {
                let half = size / 2;
                swab_array(&mut buf[..half * 2]);
            }
        }
        let buf = self.output_buffer[..size].to_vec();
        let written = if self.opts.sparse_flag {
            self.sparse_write(fd, &buf, flush)
        } else {
            ffi::sys_write(fd, &buf)
        };
        if written != size as isize {
            if written == -1 {
                let e = ffi::errno();
                fatal_errno(b"write error", e);
            } else {
                fatal(b"write error: partial write");
            }
        }
        self.output_bytes += size as u64;
        self.out_pos = 0;
        self.output_size = 0;
    }

    /// sparse_write (util.c): `sparse_delayed` is C's static
    /// delayed_seek_count; `seek_count` is per-call.
    fn sparse_write(&mut self, fd: i32, buf: &[u8], flush: bool) -> isize {
        const DISKBLOCKSIZE: usize = 512;
        let mut nwritten: i64 = 0;
        let mut seek_count: i64 = 0;
        let mut start: Option<usize> = Some(0);
        let mut pos = 0usize;
        let mut left = buf.len();
        #[derive(PartialEq, Clone, Copy)]
        enum St {
            Begin,
            InZeros,
            NotInZeros,
        }
        let mut state = if self.sparse_delayed != 0 {
            St::InZeros
        } else {
            St::Begin
        };
        while left > 0 {
            let rest = left;
            if rest < DISKBLOCKSIZE {
                state = St::NotInZeros;
            } else if buf[pos..pos + rest].iter().all(|&b| b == 0) {
                if state == St::NotInZeros {
                    let s = start.unwrap_or(pos);
                    let bytes = pos - s + rest;
                    let n = ffi::sys_write(fd, &buf[s..s + bytes]);
                    if n == -1 {
                        return -1;
                    }
                    nwritten += n as i64;
                    if n < bytes as isize {
                        return (nwritten + seek_count) as isize;
                    }
                    start = None;
                } else {
                    seek_count += rest as i64;
                }
                state = St::InZeros;
            } else {
                seek_count += self.sparse_delayed;
                if ffi::sys_lseek(fd, seek_count, SEEK_CUR) == -1 {
                    return -1;
                }
                self.sparse_delayed = 0;
                seek_count = 0;
                state = St::NotInZeros;
                start = Some(pos);
            }
            pos += rest;
            left -= rest;
        }
        if state != St::InZeros {
            seek_count += self.sparse_delayed;
            if seek_count != 0 && ffi::sys_lseek(fd, seek_count, SEEK_CUR) == -1 {
                return -1;
            }
            self.sparse_delayed = 0;
            seek_count = 0;
            let n = match start {
                Some(s) => ffi::sys_write(fd, &buf[s..pos]),
                None => 0,
            };
            if n == -1 {
                return -1;
            }
            nwritten += n as i64;
        }
        self.sparse_delayed += seek_count;
        if flush && self.sparse_delayed != 0 {
            if ffi::sys_lseek(fd, self.sparse_delayed - 1, SEEK_CUR) == -1 {
                return -1;
            }
            let n = ffi::sys_write(fd, &[0u8]);
            if n != 1 {
                return n;
            }
            self.sparse_delayed = 0;
        }
        (nwritten + seek_count) as isize
    }

    /// copy_files_tape_to_disk — also accumulates crc when crc_i_flag.
    fn copy_tape_to_disk(&mut self, fd_in: i32, fd_out: i32, num_bytes: u64) {
        let mut left = num_bytes;
        while left > 0 {
            if self.input_size == 0 {
                self.fill_input(fd_in, self.io_block());
            }
            let size = (self.input_size as u64).min(left);
            if self.crc_i_flag {
                for k in 0..size as usize {
                    self.crc = self
                        .crc
                        .wrapping_add(self.input_buffer[self.in_pos + k] as u32);
                }
            }
            let chunk = self.input_buffer[self.in_pos..self.in_pos + size as usize].to_vec();
            self.disk_write(fd_out, &chunk);
            self.in_pos += size as usize;
            self.input_size -= size as usize;
            left -= size;
        }
    }

    /// copy_files_disk_to_disk
    fn copy_disk_to_disk(&mut self, fd_in: i32, fd_out: i32, num_bytes: u64, filename: &[u8]) {
        let mut left = num_bytes;
        let orig = num_bytes;
        while left > 0 {
            if self.input_size == 0 {
                let rc = self.disk_fill_input(fd_in, left);
                if rc != 0 {
                    if rc > 0 {
                        let mut m = b"File ".to_vec();
                        m.extend_from_slice(filename);
                        m.extend_from_slice(b" shrunk by ");
                        m.extend_from_slice(left.to_string().as_bytes());
                        m.extend_from_slice(b" byte");
                        if left != 1 {
                            m.push(b's');
                        }
                        m.extend_from_slice(b", padding with zeros");
                        error_msg(&m);
                    } else {
                        let mut full = Vec::new();
                        full.extend_from_slice(b"Read error at byte ");
                        full.extend_from_slice((orig - left).to_string().as_bytes());
                        full.extend_from_slice(b" in file ");
                        full.extend_from_slice(filename);
                        full.extend_from_slice(b", padding with zeros");
                        error_msg(&full);
                    }
                    self.write_nuls(fd_out, left, false);
                    break;
                }
            }
            let size = (self.input_size as u64).min(left);
            if self.crc_i_flag {
                for k in 0..size as usize {
                    self.crc = self
                        .crc
                        .wrapping_add(self.input_buffer[self.in_pos + k] as u32);
                }
            }
            let chunk = self.input_buffer[self.in_pos..self.in_pos + size as usize].to_vec();
            self.disk_write(fd_out, &chunk);
            self.in_pos += size as usize;
            self.input_size -= size as usize;
            left -= size;
        }
    }

    /// copy_files_disk_to_tape
    fn copy_disk_to_tape(&mut self, fd_in: i32, fd_out: i32, num_bytes: u64, filename: &[u8]) {
        let mut left = num_bytes;
        let orig = num_bytes;
        while left > 0 {
            if self.input_size == 0 {
                let rc = self.disk_fill_input(fd_in, left);
                if rc != 0 {
                    if rc > 0 {
                        let mut m2 = b"File ".to_vec();
                        m2.extend_from_slice(filename);
                        m2.extend_from_slice(b" shrunk by ");
                        m2.extend_from_slice(left.to_string().as_bytes());
                        m2.extend_from_slice(b" byte");
                        if left != 1 {
                            m2.push(b's');
                        }
                        m2.extend_from_slice(b", padding with zeros");
                        error_msg(&m2);
                    } else {
                        let mut full = Vec::new();
                        full.extend_from_slice(b"Read error at byte ");
                        full.extend_from_slice((orig - left).to_string().as_bytes());
                        full.extend_from_slice(b" in file ");
                        full.extend_from_slice(filename);
                        full.extend_from_slice(b", padding with zeros");
                        error_msg(&full);
                    }
                    self.write_nuls(fd_out, left, true);
                    break;
                }
            }
            let size = (self.input_size as u64).min(left);
            if self.crc_i_flag {
                for k in 0..size as usize {
                    self.crc = self
                        .crc
                        .wrapping_add(self.input_buffer[self.in_pos + k] as u32);
                }
            }
            let chunk = self.input_buffer[self.in_pos..self.in_pos + size as usize].to_vec();
            self.tape_write(fd_out, &chunk);
            self.in_pos += size as usize;
            self.input_size -= size as usize;
            left -= size;
        }
    }

    /// read_for_checksum
    fn read_for_checksum(&mut self, fd: i32, file_size: u64, file_name: &[u8]) -> u32 {
        let mut crc: u32 = 0;
        let mut left = file_size;
        let mut buf = [0u8; 8192];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = ffi::sys_read(fd, &mut buf[..want]);
            if n < 0 {
                let mut m = b"cannot read checksum for ".to_vec();
                m.extend_from_slice(file_name);
                let e = ffi::errno();
                fatal_errno(&m, e);
            }
            if n == 0 {
                break;
            }
            for &b in &buf[..n as usize] {
                crc = crc.wrapping_add(b as u32);
            }
            left -= n as u64;
        }
        if ffi::sys_lseek(fd, 0, SEEK_SET) == -1 {
            let mut m = b"cannot read checksum for ".to_vec();
            m.extend_from_slice(file_name);
            let e = ffi::errno();
            fatal_errno(&m, e);
        }
        crc
    }

    /// warn_if_file_changed
    fn warn_if_file_changed(&self, file_name: &[u8], old_size: u64, old_mtime: i64) {
        let st = match xstat(
            self.opts.xstat_is_stat,
            Path::new(OsStr::from_bytes(file_name)),
        ) {
            Ok(s) => s,
            Err(e) => {
                ffi::set_errno_override(e.raw_os_error().unwrap_or(0));
                stat_error(file_name);
                return;
            }
        };
        if st.size > old_size as i64 {
            let mut m = b"File ".to_vec();
            m.extend_from_slice(file_name);
            m.extend_from_slice(b" grew, ");
            let diff = st.size as u64 - old_size;
            m.extend_from_slice(diff.to_string().as_bytes());
            m.extend_from_slice(b" new byte");
            if diff != 1 {
                m.push(b's');
            }
            m.extend_from_slice(b" not copied");
            error_msg(&m);
        } else if st.mtime != old_mtime {
            let mut m = b"File ".to_vec();
            m.extend_from_slice(file_name);
            m.extend_from_slice(b" was modified while being copied");
            error_msg(&m);
        }
    }

    /// set_file_times
    fn set_file_times(&self, fd: i32, name: &[u8], atime: i64, mtime: i64, nofollow: bool) {
        let r = ffi::set_times(fd, name, atime, mtime, nofollow);
        if r < 0 && ffi::errno() != 30
        /* EROFS */
        {
            utime_error(name);
        }
    }

    /* ---------------- get_next_reel ---------------- */

    fn open_archive_fd(&self, name: &[u8]) -> i32 {
        let p = Path::new(OsStr::from_bytes(name));
        let file = match self.mode {
            Mode::CopyIn => OpenOptions::new().read(true).open(p),
            Mode::CopyOut => {
                if self.opts.append_flag {
                    OpenOptions::new().read(true).write(true).open(p)
                } else {
                    OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o666)
                        .open(p)
                }
            }
            Mode::CopyPass => OpenOptions::new().read(true).open(p),
        };
        match file {
            Ok(f) => {
                let fd = std::os::unix::io::AsRawFd::as_raw_fd(&f);
                std::mem::forget(f);
                fd
            }
            Err(_) => -1,
        }
    }

    /// get_next_reel for input: perform the /dev/tty interaction and
    /// reopen the archive on the same fd number (util.c get_next_reel).
    /// Does not read; callers retry their read on `fd` afterwards.
    fn get_next_reel_input(&mut self, fd: i32) {
        self.reel_tty_setup();
        let msg = if self.opts.new_media_message.is_some() {
            self.opts.new_media_message.clone().unwrap()
        } else if let Some(m) = &self.opts.new_media_message_with_number {
            let mut v = m.clone();
            v.extend_from_slice(self.reel_number.to_string().as_bytes());
            if let Some(a) = &self.opts.new_media_message_after_number {
                v.extend_from_slice(a);
            }
            v
        } else if self.opts.archive_name.is_some() {
            b"Found end of tape.  Load next tape and press RETURN. ".to_vec()
        } else {
            b"Found end of tape.  To continue, type device/file name when ready.\n".to_vec()
        };
        if let Some(t) = &mut self.tty_out {
            let _ = t.write_all(&msg);
            let _ = t.flush();
        }
        self.reel_number += 1;

        // tape_offline + rmtclose
        ffi::sys_close(fd);

        let mut tape_des: i32 = fd; // C keeps the old value until reopen
        if let Some(name) = self.opts.archive_name.clone() {
            // consume a line from tty_in (wait for RETURN)
            self.tty_read_line();
            tape_des = self.open_archive_fd(&name);
            if tape_des < 0 {
                open_error(&name);
            }
        } else {
            loop {
                if tape_des < 0 {
                    if let Some(t) = &mut self.tty_out {
                        let _ = t.write_all(b"To continue, type device/file name when ready.\n");
                        let _ = t.flush();
                    }
                }
                let name = self.tty_read_line();
                if name.is_empty() {
                    std::process::exit(2);
                }
                tape_des = self.open_archive_fd(&name);
                if tape_des < 0 {
                    open_error(&name);
                } else {
                    break;
                }
            }
        }

        if tape_des != fd {
            let mut m = b"internal error: tape descriptor changed from ".to_vec();
            m.extend_from_slice(fd.to_string().as_bytes());
            m.extend_from_slice(b" to ");
            m.extend_from_slice(tape_des.to_string().as_bytes());
            fatal(&m);
        }
    }

    /// ds_fgets on tty_in: read one line, strip the trailing newline.
    /// Returns empty vec on EOF.
    fn tty_read_line(&mut self) -> Vec<u8> {
        let mut name = Vec::new();
        if let Some(t) = &mut self.tty_in {
            let mut b = [0u8; 1];
            loop {
                match t.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if b[0] == b'\n' {
                            break;
                        }
                        name.push(b[0]);
                    }
                }
            }
        }
        name
    }

    fn get_next_reel_output(&mut self, fd: i32) {
        // Same /dev/tty interaction as input; reopens for writing.
        self.reel_tty_setup();
        let msg = if self.opts.new_media_message.is_some() {
            self.opts.new_media_message.clone().unwrap()
        } else if let Some(m) = &self.opts.new_media_message_with_number {
            let mut v = m.clone();
            v.extend_from_slice(self.reel_number.to_string().as_bytes());
            if let Some(a) = &self.opts.new_media_message_after_number {
                v.extend_from_slice(a);
            }
            v
        } else if self.opts.archive_name.is_some() {
            b"Found end of tape.  Load next tape and press RETURN. ".to_vec()
        } else {
            b"Found end of tape.  To continue, type device/file name when ready.\n".to_vec()
        };
        if let Some(t) = &mut self.tty_out {
            let _ = t.write_all(&msg);
            let _ = t.flush();
        }
        self.reel_number += 1;

        ffi::sys_close(fd);

        let mut tape_des: i32 = fd;
        if let Some(name) = self.opts.archive_name.clone() {
            self.tty_read_line();
            tape_des = self.open_archive_fd(&name);
            if tape_des < 0 {
                open_error(&name);
            }
        } else {
            loop {
                if tape_des < 0 {
                    if let Some(t) = &mut self.tty_out {
                        let _ = t.write_all(b"To continue, type device/file name when ready.\n");
                        let _ = t.flush();
                    }
                }
                let name = self.tty_read_line();
                if name.is_empty() {
                    std::process::exit(2);
                }
                tape_des = self.open_archive_fd(&name);
                if tape_des < 0 {
                    open_error(&name);
                } else {
                    break;
                }
            }
        }

        if tape_des != fd {
            let mut m = b"internal error: tape descriptor changed from ".to_vec();
            m.extend_from_slice(fd.to_string().as_bytes());
            m.extend_from_slice(b" to ");
            m.extend_from_slice(tape_des.to_string().as_bytes());
            fatal(&m);
        }
    }

    fn reel_tty_setup(&mut self) {
        if self.tty_in.is_none() {
            self.tty_in = OpenOptions::new().read(true).open("/dev/tty").ok();
            if self.tty_in.is_none() {
                // C: error(PAXEXIT_FAILURE, errno, TTY_NAME)
                let e = ffi::errno();
                fatal_errno(b"/dev/tty", e);
            }
            self.tty_out = OpenOptions::new().write(true).open("/dev/tty").ok();
            if self.tty_out.is_none() {
                let e = ffi::errno();
                fatal_errno(b"/dev/tty", e);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* Error helpers (paxerror.c)                                          */
/* ------------------------------------------------------------------ */

fn qcolon(name: &[u8]) -> Vec<u8> {
    quotearg(name, true)
}

fn call_arg_error(call: &[u8], name: &[u8], err: i32) {
    mark_failed();
    let mut m = qcolon(name);
    m.extend_from_slice(b": Cannot ");
    m.extend_from_slice(call);
    let mut full = prog();
    full.extend_from_slice(b": ");
    full.extend_from_slice(&m);
    full.extend_from_slice(b": ");
    full.extend_from_slice(ffi::strerror(err).as_bytes());
    full.push(b'\n');
    stderr_write(&full);
}

pub fn stat_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"stat", name, e);
}

pub fn open_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"open", name, e);
}

pub fn mkdir_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"mkdir", name, e);
}

pub fn mknod_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"mknod", name, e);
}

pub fn close_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"close", name, e);
}

pub fn unlink_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"unlink", name, e);
}

pub fn readlink_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"readlink", name, e);
}

pub fn readlink_warn(name: &[u8]) {
    let e = ffi::errno();
    let mut m = qcolon(name);
    m.extend_from_slice(b": Warning: Cannot readlink");
    let mut full = prog();
    full.extend_from_slice(b": ");
    full.extend_from_slice(&m);
    full.extend_from_slice(b": ");
    full.extend_from_slice(ffi::strerror(e).as_bytes());
    full.push(b'\n');
    stderr_write(&full);
}

pub fn utime_error(name: &[u8]) {
    let e = ffi::errno();
    call_arg_error(b"utime", name, e);
}

pub fn chmod_error_details(name: &[u8], mode: u32) {
    let e = ffi::errno();
    let mbuf = mode_string(mode);
    let mut m = qcolon(name);
    m.extend_from_slice(b": Cannot change mode to ");
    m.extend_from_slice(&mbuf);
    let mut full = prog();
    full.extend_from_slice(b": ");
    full.extend_from_slice(&m);
    full.extend_from_slice(b": ");
    full.extend_from_slice(ffi::strerror(e).as_bytes());
    full.push(b'\n');
    stderr_write(&full);
}

pub fn chown_error_details(name: &[u8], uid: u32, gid: u32) {
    let e = ffi::errno();
    let mut m = qcolon(name);
    m.extend_from_slice(b": Cannot change ownership to uid ");
    m.extend_from_slice(uid.to_string().as_bytes());
    m.extend_from_slice(b", gid ");
    m.extend_from_slice(gid.to_string().as_bytes());
    let mut full = prog();
    full.extend_from_slice(b": ");
    full.extend_from_slice(&m);
    full.extend_from_slice(b": ");
    full.extend_from_slice(ffi::strerror(e).as_bytes());
    full.push(b'\n');
    stderr_write(&full);
}

pub fn symlink_error(contents: &[u8], name: &[u8]) {
    let e = ffi::errno();
    let mut m = qcolon(name);
    m.extend_from_slice(b": Cannot create symlink to ");
    m.extend_from_slice(&quote(contents));
    let mut full = prog();
    full.extend_from_slice(b": ");
    full.extend_from_slice(&m);
    full.extend_from_slice(b": ");
    full.extend_from_slice(ffi::strerror(e).as_bytes());
    full.push(b'\n');
    stderr_write(&full);
}

/* ------------------------------------------------------------------ */
/* mode_string / filemode                                              */
/* ------------------------------------------------------------------ */

/// pax_decode_mode — 10-char rwx string.
/// filemode.c mode_string: 10 chars, type letter + rwx bits.
pub fn mode_string(mode: u32) -> Vec<u8> {
    let m = mode & 0o7777;
    let mut s = Vec::with_capacity(10);
    // ftypelet (order matters, matching filemode.c)
    let ftype = match mode & CP_IFMT {
        CP_IFBLK => b'b',
        CP_IFCHR => b'c',
        CP_IFDIR => b'd',
        CP_IFREG => b'-',
        CP_IFIFO => b'p',
        CP_IFLNK => b'l',
        CP_IFSOCK => b's',
        _ => b'?',
    };
    s.push(ftype);
    s.push(if m & S_IRUSR != 0 { b'r' } else { b'-' });
    s.push(if m & S_IWUSR != 0 { b'w' } else { b'-' });
    s.push(if m & S_ISUID != 0 {
        if m & S_IXUSR != 0 {
            b's'
        } else {
            b'S'
        }
    } else if m & S_IXUSR != 0 {
        b'x'
    } else {
        b'-'
    });
    s.push(if m & S_IRGRP != 0 { b'r' } else { b'-' });
    s.push(if m & S_IWGRP != 0 { b'w' } else { b'-' });
    s.push(if m & S_ISGID != 0 {
        if m & S_IXGRP != 0 {
            b's'
        } else {
            b'S'
        }
    } else if m & S_IXGRP != 0 {
        b'x'
    } else {
        b'-'
    });
    s.push(if m & S_IROTH != 0 { b'r' } else { b'-' });
    s.push(if m & S_IWOTH != 0 { b'w' } else { b'-' });
    s.push(if m & S_ISVTX != 0 {
        if m & S_IXOTH != 0 {
            b't'
        } else {
            b'T'
        }
    } else if m & S_IXOTH != 0 {
        b'x'
    } else {
        b'-'
    });
    s
}

/* ------------------------------------------------------------------ */
/* stat helpers                                                        */
/* ------------------------------------------------------------------ */

pub struct StatInfo {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub size: i64,
    pub mtime: i64,
    pub atime: i64,
    pub rdev: u64,
    pub is_dir: bool,
    pub is_reg: bool,
    pub is_lnk: bool,
    pub is_chr: bool,
    pub is_blk: bool,
    pub is_fifo: bool,
    pub is_sock: bool,
}

impl StatInfo {
    /// Full st_mode including file-type bits.
    pub fn mode_full(&self) -> u32 {
        let t = if self.is_dir {
            CP_IFDIR
        } else if self.is_reg {
            CP_IFREG
        } else if self.is_lnk {
            CP_IFLNK
        } else if self.is_chr {
            CP_IFCHR
        } else if self.is_blk {
            CP_IFBLK
        } else if self.is_fifo {
            CP_IFIFO
        } else if self.is_sock {
            CP_IFSOCK
        } else {
            0
        };
        self.mode | t
    }
}

fn meta_to_stat(m: &fs::Metadata) -> StatInfo {
    let mode = m.mode();
    StatInfo {
        dev: m.dev(),
        ino: m.ino(),
        mode: mode & 0o7777,
        uid: m.uid(),
        gid: m.gid(),
        nlink: m.nlink(),
        size: m.size() as i64,
        mtime: m.mtime(),
        atime: m.atime(),
        rdev: m.rdev(),
        is_dir: m.is_dir(),
        is_reg: m.is_file(),
        is_lnk: m.file_type().is_symlink(),
        is_chr: (mode & 0o170000) == 0o020000,
        is_blk: (mode & 0o170000) == 0o060000,
        is_fifo: (mode & 0o170000) == 0o010000,
        is_sock: (mode & 0o170000) == 0o140000,
    }
}

/// xstat: lstat or stat depending on -L.
pub fn xstat(follow: bool, p: &Path) -> std::io::Result<StatInfo> {
    let m = if follow {
        fs::metadata(p)?
    } else {
        fs::symlink_metadata(p)?
    };
    Ok(meta_to_stat(&m))
}

impl Engine {
    fn xstat(&self, p: &Path) -> std::io::Result<StatInfo> {
        xstat(self.opts.xstat_is_stat, p)
    }
}

/// stat_to_cpio
fn stat_to_cpio(hdr: &mut FileHdr, st: &StatInfo, opts: &Opts, eng: &mut Engine) {
    // get_inode_and_dev
    if opts.renumber_inodes_option {
        if st.nlink > 1 {
            let maj = gnu_dev_major(st.dev);
            let min = gnu_dev_minor(st.dev);
            if let Some(idx) = eng
                .inode_table
                .iter()
                .position(|v| v.inode == st.ino && v.major == maj && v.minor == min)
            {
                hdr.ino = eng.inode_table[idx].trans_inode;
            } else {
                eng.add_inode(st.ino, &[], maj, min);
                hdr.ino = eng.inode_table.last().unwrap().trans_inode;
            }
        } else {
            hdr.ino = eng.next_inode;
            eng.next_inode += 1;
        }
    } else {
        hdr.ino = st.ino;
    }
    if opts.ignore_devno_option {
        hdr.dev_maj = 0;
        hdr.dev_min = 0;
    } else {
        hdr.dev_maj = gnu_dev_major(st.dev);
        hdr.dev_min = gnu_dev_minor(st.dev);
    }

    let mut mode = st.mode & 0o7777;
    if st.is_reg {
        mode |= CP_IFREG;
    } else if st.is_dir {
        mode |= CP_IFDIR;
    } else if st.is_blk {
        mode |= CP_IFBLK;
    } else if st.is_chr {
        mode |= CP_IFCHR;
    } else if st.is_fifo {
        mode |= CP_IFIFO;
    } else if st.is_lnk {
        mode |= CP_IFLNK;
    } else if st.is_sock {
        mode |= CP_IFSOCK;
    }
    hdr.mode = mode;
    hdr.nlink = st.nlink;
    hdr.uid = if opts.set_owner_flag {
        opts.set_owner
    } else {
        st.uid
    };
    hdr.gid = if opts.set_group_flag {
        opts.set_group
    } else {
        st.gid
    };
    if st.is_blk || st.is_chr {
        hdr.rdev_maj = gnu_dev_major(st.rdev);
        hdr.rdev_min = gnu_dev_minor(st.rdev);
    } else {
        hdr.rdev_maj = 0;
        hdr.rdev_min = 0;
    }
    hdr.mtime = st.mtime;
    hdr.filesize = st.size;
    hdr.chksum = 0;
    hdr.tar_linkname = None;
}

impl Engine {
    /* ---------------- inode table ---------------- */

    fn find_inode_val(&self, ino: u64, maj: u64, min: u64) -> Option<usize> {
        self.inode_table
            .iter()
            .position(|v| v.inode == ino && v.major == maj && v.minor == min)
    }

    fn find_inode_file(&self, ino: u64, maj: u64, min: u64) -> Option<&[u8]> {
        self.find_inode_val(ino, maj, min)
            .map(|i| self.inode_table[i].file_name.as_slice())
    }

    fn add_inode(&mut self, ino: u64, name: &[u8], maj: u64, min: u64) {
        let trans = if self.opts.renumber_inodes_option {
            let t = self.next_inode;
            self.next_inode += 1;
            t
        } else {
            ino
        };
        self.inode_table.push(InodeVal {
            inode: ino,
            major: maj,
            minor: min,
            file_name: name.to_vec(),
            trans_inode: trans,
        });
    }
}

/* ------------------------------------------------------------------ */
/* idcache (getuser/getgroup/getuidbyname/getgidbyname)                */
/* ------------------------------------------------------------------ */

static USER_CACHE: std::sync::Mutex<Vec<(u32, Vec<u8>)>> = std::sync::Mutex::new(Vec::new());
static GROUP_CACHE: std::sync::Mutex<Vec<(u32, Vec<u8>)>> = std::sync::Mutex::new(Vec::new());

fn getuser(uid: u32) -> Vec<u8> {
    let mut cache = USER_CACHE.lock().unwrap();
    if let Some((_, n)) = cache.iter().find(|(i, _)| *i == uid) {
        return n.clone();
    }
    let name = match ffi::getpwuid(uid) {
        Some((n, _, _)) => n.into_bytes(),
        None => uid.to_string().into_bytes(),
    };
    cache.push((uid, name.clone()));
    name
}

fn getgroup(gid: u32) -> Vec<u8> {
    let mut cache = GROUP_CACHE.lock().unwrap();
    if let Some((_, n)) = cache.iter().find(|(i, _)| *i == gid) {
        return n.clone();
    }
    let name = match ffi::getgrgid(gid) {
        Some((n, _)) => n.into_bytes(),
        None => gid.to_string().into_bytes(),
    };
    cache.push((gid, name.clone()));
    name
}

fn getuidbyname(name: &[u8]) -> Option<u32> {
    ffi::getpwnam(name).map(|(_, u, _)| u)
}

fn getgidbyname(name: &[u8]) -> Option<u32> {
    ffi::getgrnam(name).map(|(_, g)| g)
}

/* ------------------------------------------------------------------ */
/* fnmatch (flags = 0)                                                 */
/* ------------------------------------------------------------------ */

fn fnmatch_class(pat: &[u8], i: &mut usize, c: u8) -> Option<bool> {
    // pat[*i] == '['; returns Some(matched) or None if no closing ']'.
    let mut j = *i + 1;
    let mut negate = false;
    if j < pat.len() && (pat[j] == b'!' || pat[j] == b'^') {
        negate = true;
        j += 1;
    }
    let mut matched = false;
    let mut first = true;
    while j < pat.len() && (first || pat[j] != b']') {
        first = false;
        if pat[j] == b'\\' && j + 1 < pat.len() {
            j += 1;
            if pat[j] == c {
                matched = true;
            }
            j += 1;
            continue;
        }
        if j + 2 < pat.len() && pat[j + 1] == b'-' && pat[j + 2] != b']' {
            let lo = pat[j];
            let hi = pat[j + 2];
            if lo <= c && c <= hi {
                matched = true;
            }
            j += 3;
            continue;
        }
        if pat[j] == c {
            matched = true;
        }
        j += 1;
    }
    if j >= pat.len() {
        return None; // unterminated
    }
    *i = j + 1;
    Some(matched != negate)
}

fn fnmatch_here(pat: &[u8], mut pi: usize, text: &[u8], mut ti: usize) -> bool {
    while pi < pat.len() {
        match pat[pi] {
            b'*' => {
                // collapse consecutive '*'
                while pi < pat.len() && pat[pi] == b'*' {
                    pi += 1;
                }
                if pi == pat.len() {
                    return true;
                }
                for k in ti..=text.len() {
                    if fnmatch_here(pat, pi, text, k) {
                        return true;
                    }
                }
                return false;
            }
            b'?' => {
                if ti >= text.len() {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            b'[' => {
                if ti >= text.len() {
                    return false;
                }
                let mut j = pi;
                match fnmatch_class(pat, &mut j, text[ti]) {
                    Some(true) => {
                        pi = j;
                        ti += 1;
                    }
                    Some(false) => return false,
                    None => {
                        // literal '['
                        if text[ti] != b'[' {
                            return false;
                        }
                        pi += 1;
                        ti += 1;
                    }
                }
            }
            b'\\' => {
                pi += 1;
                if pi >= pat.len() {
                    return false;
                }
                if ti >= text.len() || text[ti] != pat[pi] {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            c => {
                if ti >= text.len() || text[ti] != c {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == text.len()
}

/// fnmatch(pattern, name, 0)
pub fn fnmatch(pattern: &[u8], name: &[u8]) -> bool {
    fnmatch_here(pattern, 0, name, 0)
}

/* ------------------------------------------------------------------ */
/* safer_name_suffix (paxnames.c)                                      */
/* ------------------------------------------------------------------ */

static STRIPPED_MEMBER_PREFIXES: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());
static STRIPPED_LINK_PREFIXES: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

fn is_slash(c: u8) -> bool {
    c == b'/'
}

fn prefix_warned(link_target: bool, prefix: &[u8]) -> bool {
    let table = if link_target {
        &STRIPPED_LINK_PREFIXES
    } else {
        &STRIPPED_MEMBER_PREFIXES
    };
    let mut table = table.lock().unwrap();
    if table.iter().any(|p| p == prefix) {
        return true;
    }
    table.push(prefix.to_vec());
    false
}

/// cpio_safer_name_suffix: strips fs prefixes, ".." components, and
/// leading slashes unless absolute_names; substitutes "." for empty;
/// then strips leading "./" when strip_leading_dots.
pub fn safer_name_suffix(
    name: &mut Vec<u8>,
    link_target: bool,
    absolute_names: bool,
    strip_leading_dots: bool,
) {
    let n = name.len();
    let p = if absolute_names {
        0
    } else {
        // FILE_SYSTEM_PREFIX_LEN is 0 on Linux.
        let mut prefix_len = 0usize;
        let mut i = prefix_len;
        while i < n {
            // component-start ".." check (exact component)
            if name[i] == b'.'
                && i + 1 < n
                && name[i + 1] == b'.'
                && (i + 2 >= n || is_slash(name[i + 2]))
            {
                prefix_len = i + 2;
            }
            // skip rest of component (through the '/' or to end)
            loop {
                if i >= n {
                    break;
                }
                let c = name[i];
                i += 1;
                if is_slash(c) {
                    break;
                }
            }
        }
        // skip leading slashes after prefix_len
        let mut j = prefix_len;
        while j < n && is_slash(name[j]) {
            j += 1;
        }
        prefix_len = j;
        if prefix_len > 0 {
            let prefix = name[..prefix_len].to_vec();
            if !prefix_warned(link_target, &prefix) {
                let mut m = b"Removing leading `".to_vec();
                m.extend_from_slice(&prefix);
                m.extend_from_slice(b"' from ");
                if link_target {
                    m.extend_from_slice(b"hard link targets");
                } else {
                    m.extend_from_slice(b"member names");
                }
                error_msg(&m);
            }
        }
        prefix_len
    };
    if p >= n {
        if p == 0 {
            let mut m = b"Substituting `.' for empty ".to_vec();
            if link_target {
                m.extend_from_slice(b"hard link target");
            } else {
                m.extend_from_slice(b"member name");
            }
            error_msg(&m);
        }
        *name = b".".to_vec();
        return;
    }
    let mut q = p;
    if strip_leading_dots
        && !(q + 1 < n && name[q] == b'.' && name[q + 1] == b'/' && q + 1 == n - 1)
    {
        // C: strcmp(p, "./") — strip unless remainder is exactly "./"
        let remainder = &name[q..];
        if remainder != b"./" {
            while q < n && name[q] == b'.' && q + 1 < n && name[q + 1] == b'/' {
                q += 1;
                while q < n && is_slash(name[q]) {
                    q += 1;
                }
            }
        }
    }
    if q > 0 {
        name.drain(..q);
    }
}

fn dir_name(name: &[u8]) -> Vec<u8> {
    match name.iter().rposition(|&b| b == b'/') {
        None => b".".to_vec(),
        Some(0) => b"/".to_vec(),
        Some(i) => name[..i].to_vec(),
    }
}

fn strip_trailing_slashes(name: &mut Vec<u8>) {
    while name.len() > 1 && name.last() == Some(&b'/') {
        name.pop();
    }
}

/* ------------------------------------------------------------------ */
/* make_path (gnulib)                                                  */
/* ------------------------------------------------------------------ */

impl Engine {
    /// create_all_directories
    fn create_all_directories(&mut self, name: &[u8]) {
        let dir = dir_name(name);
        if !(dir.len() == 1 && dir[0] == b'.') {
            self.make_path(&dir, self.opts.warn_option & WARN_INTERDIR != 0);
        }
    }

    /// make_path — creates leading directories; delayed setstat entries
    /// are queued for apply_delayed_set_stat.
    fn make_path(&mut self, argpath: &[u8], verbose: bool) {
        let p = Path::new(OsStr::from_bytes(argpath));
        if fs::metadata(p).is_ok() {
            // exists; must be dir
            if !p.is_dir() {
                let mut m = b"`".to_vec();
                m.extend_from_slice(argpath);
                m.extend_from_slice(b"' exists but is not a directory");
                error_msg(&m);
                std::process::exit(2);
            }
            return;
        }
        let tmpmode = MODE_RWX & !self.newdir_umask;
        let invert = if ffi::geteuid() == 0 {
            0
        } else {
            MODE_WXUSR & !tmpmode
        };
        let mode = tmpmode ^ invert;
        // walk components
        let mut dirpath: Vec<u8> = Vec::new();
        let bytes = argpath;
        let mut i = 0;
        // skip leading slashes
        while i < bytes.len() && bytes[i] == b'/' {
            dirpath.push(b'/');
            i += 1;
        }
        // The C algorithm stats progressively longer prefixes.
        // Reimplement: iterate over '/' positions.
        let mut comps: Vec<usize> = Vec::new(); // indices of '/' separators
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'/' {
                comps.push(idx);
            }
        }
        // Build progressively: for each slash position, prefix = bytes[..pos]
        let mut last = 0usize;
        for &pos in &comps {
            if pos == 0 {
                continue; // leading slash already handled
            }
            let prefix = &bytes[..pos];
            if prefix.is_empty() {
                continue;
            }
            let pp = Path::new(OsStr::from_bytes(prefix));
            if fs::metadata(pp).is_err() {
                match fs::create_dir(pp) {
                    Ok(()) => {
                        // chmod to tmpmode^invert? mkdir used `mode`
                        let _ = fs::set_permissions(pp, fs::Permissions::from_mode(mode & 0o7777));
                        if verbose {
                            let mut m = b"Creating intermediate directory `".to_vec();
                            m.extend_from_slice(prefix);
                            m.push(b'\'');
                            error_msg(&m);
                        }
                        if let Ok(md) = fs::metadata(pp) {
                            let st = meta_to_stat(&md);
                            let mut fh = FileHdr::new();
                            stat_to_cpio(&mut fh, &st, &self.opts.clone(), self);
                            fh.name = prefix.to_vec();
                            fh.namesize = prefix.len() + 1;
                            self.delay_cpio_set_stat(&fh, invert);
                        }
                    }
                    Err(e) => {
                        let mut m = b"cannot make directory `".to_vec();
                        m.extend_from_slice(prefix);
                        m.push(b'\'');
                        let mut full = prog();
                        full.extend_from_slice(b": ");
                        full.extend_from_slice(&m);
                        full.extend_from_slice(b": ");
                        full.extend_from_slice(
                            ffi::strerror(e.raw_os_error().unwrap_or(0)).as_bytes(),
                        );
                        full.push(b'\n');
                        stderr_write(&full);
                        std::process::exit(2);
                    }
                }
            } else if !pp.is_dir() {
                let mut m = b"`".to_vec();
                m.extend_from_slice(prefix);
                m.extend_from_slice(b"' exists but is not a directory");
                error_msg(&m);
                std::process::exit(2);
            }
            last = pos;
        }
        let _ = last;
        let _ = dirpath;
        // final component
        let fp = Path::new(OsStr::from_bytes(argpath));
        if fs::metadata(fp).is_err() {
            match fs::create_dir(fp) {
                Ok(()) => {
                    let _ = fs::set_permissions(fp, fs::Permissions::from_mode(mode & 0o7777));
                    if verbose {
                        let mut m = b"Creating directory `".to_vec();
                        m.extend_from_slice(argpath);
                        m.push(b'\'');
                        error_msg(&m);
                    }
                    if let Ok(md) = fs::metadata(fp) {
                        let st = meta_to_stat(&md);
                        let mut fh = FileHdr::new();
                        stat_to_cpio(&mut fh, &st, &self.opts.clone(), self);
                        fh.name = argpath.to_vec();
                        fh.namesize = argpath.len() + 1;
                        self.delay_cpio_set_stat(&fh, invert);
                    }
                }
                Err(e) => {
                    if e.raw_os_error() != Some(17)
                    /* EEXIST */
                    {
                        let mut m = b"cannot make directory `".to_vec();
                        m.extend_from_slice(argpath);
                        m.push(b'\'');
                        let mut full = prog();
                        full.extend_from_slice(b": ");
                        full.extend_from_slice(&m);
                        full.extend_from_slice(b": ");
                        full.extend_from_slice(
                            ffi::strerror(e.raw_os_error().unwrap_or(0)).as_bytes(),
                        );
                        full.push(b'\n');
                        stderr_write(&full);
                        std::process::exit(2);
                    }
                }
            }
        }
    }

    /* ---------------- delayed set stat ---------------- */

    fn delay_cpio_set_stat(&mut self, file_stat: &FileHdr, invert: u32) {
        self.delayed_set_stat.push(DelayedStat {
            stat: file_stat.clone(),
            invert_permissions: invert,
        });
    }

    /// returns true if NOT found (C returns 1 when no match)
    fn repair_delayed_set_stat(&mut self, file_hdr: &FileHdr) -> bool {
        let mut v = std::mem::take(&mut self.delayed_set_stat);
        let mut found = true;
        for node in v.iter_mut().rev() {
            if node.stat.name == file_hdr.name {
                node.invert_permissions = 0;
                let name = node.stat.name.clone();
                node.stat = file_hdr.clone();
                node.stat.namesize = name.len() + 1;
                node.stat.name = name;
                found = false;
                break;
            }
        }
        self.delayed_set_stat = v;
        found
    }

    fn apply_delayed_set_stat(&mut self) {
        while let Some(node) = self.delayed_set_stat.pop() {
            let mut st = node.stat.clone();
            if node.invert_permissions != 0 {
                st.mode ^= node.invert_permissions;
            }
            self.set_perms(-1, &st);
        }
    }

    /* ---------------- cpio_mkdir / cpio_create_dir ---------------- */

    /// Returns (result, setstat_delayed); result is 0 or -errno.
    fn cpio_mkdir(&mut self, file_hdr: &FileHdr) -> (i32, bool) {
        let mut setstat_delayed = false;
        let name = file_hdr.name.clone();
        let p = Path::new(OsStr::from_bytes(&name));
        let res = if file_hdr.mode & S_IWUSR == 0 {
            match fs::create_dir(p) {
                Ok(()) => {
                    let _ = fs::set_permissions(
                        p,
                        fs::Permissions::from_mode((file_hdr.mode | S_IWUSR) & 0o7777),
                    );
                    self.delay_cpio_set_stat(file_hdr, 0);
                    setstat_delayed = true;
                    0
                }
                Err(e) => -(e.raw_os_error().unwrap_or(1)),
            }
        } else {
            match fs::create_dir(p) {
                Ok(()) => {
                    let _ =
                        fs::set_permissions(p, fs::Permissions::from_mode(file_hdr.mode & 0o7777));
                    0
                }
                Err(e) => -(e.raw_os_error().unwrap_or(1)),
            }
        };
        (res, setstat_delayed)
    }

    fn cpio_create_dir(&mut self, file_hdr: &FileHdr, existing_dir: bool) -> i32 {
        if self.opts.to_stdout_option {
            return 0;
        }
        let mut fh = file_hdr.clone();
        strip_trailing_slashes(&mut fh.name);
        if fh.name.len() == 1 && fh.name[0] == b'.' {
            return 0;
        }
        let (mut res, mut setstat_delayed) = if !existing_dir {
            self.cpio_mkdir(&fh)
        } else {
            (0, false)
        };
        if res < 0 && self.opts.create_dir_flag {
            self.create_all_directories(&fh.name);
            let r = self.cpio_mkdir(&fh);
            res = r.0;
            setstat_delayed = r.1;
        }
        if res < 0 {
            let errno = -res;
            if errno != 17
            /* EEXIST */
            {
                mkdir_error(&fh.name);
                return -1;
            }
            let p = Path::new(OsStr::from_bytes(&fh.name));
            match fs::symlink_metadata(p) {
                Err(e) => {
                    ffi::set_errno_override(e.raw_os_error().unwrap_or(0));
                    stat_error(&fh.name);
                    return -1;
                }
                Ok(md) => {
                    if !(md.file_type().is_dir()) {
                        let mut m = qcolon(&fh.name);
                        m.extend_from_slice(b" is not a directory");
                        error_msg(&m);
                        return -1;
                    }
                }
            }
        }
        if !setstat_delayed && self.repair_delayed_set_stat(&fh) {
            self.set_perms(-1, &fh);
        }
        0
    }

    /* ---------------- permissions ---------------- */

    fn set_perms(&mut self, fd: i32, header: &FileHdr) {
        if !self.opts.no_chown_flag {
            let uid = if self.opts.set_owner_flag {
                self.opts.set_owner
            } else {
                header.uid
            };
            let gid = if self.opts.set_group_flag {
                self.opts.set_group
            } else {
                header.gid
            };
            let name = header.name.clone();
            if ffi::fchown_or_chown(fd, &name, uid as i64, gid as i64) < 0 && ffi::errno() != 1
            /* EPERM */
            {
                chown_error_details(&name, uid, gid);
            }
        }
        // chown may have turned off some permissions we wanted.
        let name = header.name.clone();
        let chmod_res = if fd >= 0 {
            // fchmod via /proc? use chmod on path for simplicity when fd<0;
            // for fd>=0 use fchmod through libc? not in ffi — use path.
            let p = Path::new(OsStr::from_bytes(&name));
            fs::set_permissions(p, fs::Permissions::from_mode(header.mode & 0o7777)).is_ok()
        } else {
            let p = Path::new(OsStr::from_bytes(&name));
            fs::set_permissions(p, fs::Permissions::from_mode(header.mode & 0o7777)).is_ok()
        };
        let _ = chmod_res;
        // check errno on failure
        if !chmod_res {
            chmod_error_details(&name, header.mode);
        }
        if self.opts.retain_time_flag {
            self.set_file_times(fd, &name, header.mtime, header.mtime, false);
        }
    }

    /* ---------------- deferred links (copyin) ---------------- */

    fn defer_copyin(&mut self, file_hdr: &FileHdr) {
        self.deferments.push(Deferment::new(file_hdr));
    }

    fn create_defered_links(&mut self, file_hdr: &FileHdr) {
        let ino = file_hdr.ino;
        let maj = file_hdr.dev_maj;
        let min = file_hdr.dev_min;
        let target = file_hdr.name.clone();
        let mut i = 0;
        while i < self.deferments.len() {
            let d = &self.deferments[i];
            if d.header.ino == ino && d.header.dev_maj == maj && d.header.dev_min == min {
                let link_name = d.header.name.clone();
                self.deferments.remove(i);
                self.link_to_name(&link_name, &target);
            } else {
                i += 1;
            }
        }
    }

    /// returns 0 if a deferred link was found and copy attempted, -1 else
    fn create_defered_links_to_skipped(&mut self, file_hdr: &mut FileHdr, fd_in: i32) -> i32 {
        if file_hdr.filesize == 0 {
            return -1;
        }
        let ino = file_hdr.ino;
        let maj = file_hdr.dev_maj;
        let min = file_hdr.dev_min;
        let mut i = 0;
        while i < self.deferments.len() {
            let d = &self.deferments[i];
            if d.header.ino == ino && d.header.dev_maj == maj && d.header.dev_min == min {
                let name = d.header.name.clone();
                self.deferments.remove(i);
                file_hdr.set_name(&name);
                self.copyin_regular_file(file_hdr, fd_in);
                return 0;
            }
            i += 1;
        }
        -1
    }

    fn create_final_defers(&mut self) {
        // C iterates head->next = most recently deferred first.
        while let Some(d) = self.deferments.pop() {
            let hdr = d.header.clone();
            if self.link_to_maj_min_ino(&hdr.name, hdr.dev_maj, hdr.dev_min, hdr.ino) == 0 {
                continue;
            }
            let name = hdr.name.clone();
            let p = Path::new(OsStr::from_bytes(&name));
            let out = match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(p)
            {
                Ok(f) => f,
                Err(_) if self.opts.create_dir_flag => {
                    self.create_all_directories(&name);
                    match OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(p)
                    {
                        Ok(f) => f,
                        Err(_) => {
                            open_error(&name);
                            continue;
                        }
                    }
                }
                Err(_) => {
                    open_error(&name);
                    continue;
                }
            };
            let fd = std::os::unix::io::AsRawFd::as_raw_fd(&out);
            self.set_perms(fd, &hdr);
            drop(out);
        }
    }

    /* ---------------- hard links ---------------- */

    fn link_to_name(&mut self, link_name: &[u8], link_target: &[u8]) -> i32 {
        let lp = Path::new(OsStr::from_bytes(link_name));
        let tp = Path::new(OsStr::from_bytes(link_target));
        let res = fs::hard_link(tp, lp);
        let mut r = match res {
            Ok(()) => 0,
            Err(e) => -(e.raw_os_error().unwrap_or(1)),
        };
        if r < 0 && self.opts.create_dir_flag {
            self.create_all_directories(link_name);
            r = match fs::hard_link(tp, lp) {
                Ok(()) => 0,
                Err(e) => -(e.raw_os_error().unwrap_or(1)),
            };
        }
        if r == 0 {
            if self.opts.verbose_flag {
                let mut m = link_target.to_vec();
                m.extend_from_slice(b" linked to ");
                m.extend_from_slice(link_name);
                error_msg(&m);
            }
        } else if self.opts.link_flag {
            let e = -r;
            let mut m = qcolon(link_target);
            m.extend_from_slice(b": Cannot hard link to ");
            m.extend_from_slice(&quotearg(link_name, false));
            let mut full = prog();
            full.extend_from_slice(b": ");
            full.extend_from_slice(&m);
            full.extend_from_slice(b": ");
            full.extend_from_slice(ffi::strerror(e).as_bytes());
            full.push(b'\n');
            stderr_write(&full);
        }
        r
    }

    /// link_to_maj_min_ino
    fn link_to_maj_min_ino(&mut self, file_name: &[u8], maj: u64, min: u64, ino: u64) -> i32 {
        if let Some(name) = self.find_inode_file(ino, maj, min).map(|v| v.to_vec()) {
            return self.link_to_name(file_name, &name);
        }
        self.add_inode(ino, file_name, maj, min);
        -1
    }

    /* ---------------- copyin file dispatch ---------------- */

    /// try_existing_file — returns Some(existing_dir) to proceed, None to skip.
    fn try_existing_file(&mut self, file_hdr: &FileHdr, fd_in: i32) -> Option<bool> {
        let p = Path::new(OsStr::from_bytes(&file_hdr.name));
        match fs::symlink_metadata(p) {
            Ok(md) => {
                let st = meta_to_stat(&md);
                if st.is_dir && (file_hdr.mode & CP_IFMT) == CP_IFDIR {
                    return Some(true);
                }
                if !self.opts.unconditional_flag && file_hdr.mtime <= st.mtime {
                    let mut m = quote(&file_hdr.name);
                    m.extend_from_slice(b" not created: newer or same age version exists");
                    error_msg(&m);
                    self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
                    return None;
                }
                let res = if st.is_dir {
                    fs::remove_dir(p)
                } else {
                    fs::remove_file(p)
                };
                if let Err(e) = res {
                    let mut m = b"cannot remove current ".to_vec();
                    m.extend_from_slice(&quotearg(&file_hdr.name, true));
                    let mut full = prog();
                    full.extend_from_slice(b": ");
                    full.extend_from_slice(&m);
                    full.extend_from_slice(b": ");
                    full.extend_from_slice(ffi::strerror(e.raw_os_error().unwrap_or(0)).as_bytes());
                    full.push(b'\n');
                    stderr_write(&full);
                    self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
                    return None;
                }
                Some(false)
            }
            Err(_) => Some(false),
        }
    }

    fn copyin_file(&mut self, file_hdr: &mut FileHdr, fd_in: i32) {
        let mut existing_dir = false;
        if !self.opts.to_stdout_option {
            match self.try_existing_file(file_hdr, fd_in) {
                Some(ed) => existing_dir = ed,
                None => return,
            }
        }
        match file_hdr.mode & CP_IFMT {
            CP_IFREG => self.copyin_regular_file(file_hdr, fd_in),
            CP_IFDIR => {
                self.cpio_create_dir(file_hdr, existing_dir);
            }
            CP_IFCHR | CP_IFBLK | CP_IFSOCK | CP_IFIFO => self.copyin_device(file_hdr),
            CP_IFLNK => self.copyin_link(file_hdr, fd_in),
            _ => {
                let mut m = quotearg(&file_hdr.name, true);
                m.extend_from_slice(b": unknown file type");
                error_msg(&m);
                self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
            }
        }
    }

    fn copyin_regular_file(&mut self, file_hdr: &mut FileHdr, fd_in: i32) {
        let out_fd: i32;
        let mut out_file: Option<File> = None;
        if !self.opts.to_stdout_option {
            // hard-link checks
            if file_hdr.nlink > 1
                && (self.opts.archive_format == Fmt::NewAscii
                    || self.opts.archive_format == Fmt::CrcAscii)
            {
                if file_hdr.filesize == 0 {
                    self.defer_copyin(file_hdr);
                    self.tape_toss(fd_in, 0);
                    self.tape_skip_padding_in(fd_in, 0);
                    return;
                }
                if self.link_to_maj_min_ino(
                    &file_hdr.name.clone(),
                    file_hdr.dev_maj,
                    file_hdr.dev_min,
                    file_hdr.ino,
                ) == 0
                {
                    self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
                    return;
                }
            } else if file_hdr.nlink > 1
                && self.opts.archive_format != Fmt::Tar
                && self.opts.archive_format != Fmt::Ustar
            {
                if self.link_to_maj_min_ino(
                    &file_hdr.name.clone(),
                    file_hdr.dev_maj,
                    file_hdr.dev_min,
                    file_hdr.ino,
                ) == 0
                {
                    self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
                    return;
                }
            } else if (self.opts.archive_format == Fmt::Tar
                || self.opts.archive_format == Fmt::Ustar)
                && file_hdr.tar_linkname.is_some()
                && file_hdr.tar_linkname.as_deref() != Some(b"")
                && file_hdr.tar_linkname.as_deref() != Some(&[][..])
            {
                let link_name = file_hdr.name.clone();
                let target = file_hdr.tar_linkname.clone().unwrap();
                let r = self.link_to_name(&link_name, &target);
                if r < 0 {
                    let mut m = b"cannot link ".to_vec();
                    m.extend_from_slice(&quotearg(&target, false));
                    m.extend_from_slice(b" to ");
                    m.extend_from_slice(&quotearg(&link_name, false));
                    let e = -r;
                    let mut full = prog();
                    full.extend_from_slice(b": ");
                    full.extend_from_slice(&m);
                    full.extend_from_slice(b": ");
                    full.extend_from_slice(ffi::strerror(e).as_bytes());
                    full.push(b'\n');
                    stderr_write(&full);
                }
                return;
            }

            // open output file
            let name = file_hdr.name.clone();
            let p = Path::new(OsStr::from_bytes(&name));
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(p);
            if f.is_err() && self.opts.create_dir_flag {
                self.create_all_directories(&name);
                f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(p);
            }
            match f {
                Ok(file) => {
                    out_fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
                    out_file = Some(file);
                }
                Err(_) => {
                    open_error(&name);
                    self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
                    return;
                }
            }
        } else {
            out_fd = 1; // STDOUT
        }

        self.crc = 0;
        let mut swapping_halfwords = false;
        let mut swapping_bytes = false;
        if self.opts.swap_halfwords_flag {
            if file_hdr.filesize % 4 == 0 {
                swapping_halfwords = true;
            } else {
                let mut full = b"cannot swap halfwords of ".to_vec();
                full.extend_from_slice(&file_hdr.name);
                full.extend_from_slice(b": odd number of halfwords");
                error_msg(&full);
            }
        }
        if self.opts.swap_bytes_flag {
            if file_hdr.filesize % 2 == 0 {
                swapping_bytes = true;
            } else {
                let mut full = b"cannot swap bytes of ".to_vec();
                full.extend_from_slice(&file_hdr.name);
                full.extend_from_slice(b": odd number of bytes");
                error_msg(&full);
            }
        }
        // stash swap state for disk_empty_output
        self.swapping_hw = swapping_halfwords;
        self.swapping_b = swapping_bytes;
        self.copy_tape_to_disk(fd_in, out_fd, file_hdr.filesize.max(0) as u64);
        self.disk_empty_output(out_fd, true);
        self.swapping_hw = false;
        self.swapping_b = false;

        if self.opts.to_stdout_option {
            if self.opts.archive_format == Fmt::CrcAscii && self.crc != file_hdr.chksum {
                self.checksum_error(file_hdr);
            }
            self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
            return;
        }

        self.set_perms(out_fd, file_hdr);
        if let Some(f) = out_file {
            drop(f);
        } else {
            // stdout: nothing to close
        }

        if self.opts.archive_format == Fmt::CrcAscii && self.crc != file_hdr.chksum {
            self.checksum_error(file_hdr);
        }
        self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
        if file_hdr.nlink > 1
            && (self.opts.archive_format == Fmt::NewAscii
                || self.opts.archive_format == Fmt::CrcAscii)
        {
            self.create_defered_links(file_hdr);
        }
    }

    fn checksum_error(&self, file_hdr: &FileHdr) {
        let mut m = quotearg(&file_hdr.name, true);
        m.extend_from_slice(b": checksum error (0x");
        m.extend_from_slice(format!("{:x}", self.crc).as_bytes());
        m.extend_from_slice(b", should be 0x");
        m.extend_from_slice(format!("{:x}", file_hdr.chksum).as_bytes());
        m.push(b')');
        error_msg(&m);
    }

    fn copyin_device(&mut self, file_hdr: &FileHdr) {
        if self.opts.to_stdout_option {
            return;
        }
        if file_hdr.nlink > 1
            && self.opts.archive_format != Fmt::Tar
            && self.opts.archive_format != Fmt::Ustar
        {
            let name = file_hdr.name.clone();
            if self.link_to_maj_min_ino(&name, file_hdr.dev_maj, file_hdr.dev_min, file_hdr.ino)
                == 0
            {
                return;
            }
        } else if self.opts.archive_format == Fmt::Ustar
            && file_hdr.tar_linkname.is_some()
            && !file_hdr.tar_linkname.as_deref().unwrap_or(b"").is_empty()
        {
            let link_name = file_hdr.name.clone();
            let target = file_hdr.tar_linkname.clone().unwrap();
            if self.link_to_name(&link_name, &target) < 0 {
                let mut m = b"cannot link ".to_vec();
                m.extend_from_slice(&quotearg(&target, false));
                m.extend_from_slice(b" to ");
                m.extend_from_slice(&quotearg(&link_name, false));
                error_msg(&m);
            }
            return;
        }

        let name = file_hdr.name.clone();
        let dev = gnu_dev_makedev(file_hdr.rdev_maj, file_hdr.rdev_min);
        let p = Path::new(OsStr::from_bytes(&name));
        let mut res = ffi::mknod(&name, file_hdr.mode, dev);
        if res < 0 && self.opts.create_dir_flag {
            self.create_all_directories(&name);
            res = ffi::mknod(&name, file_hdr.mode, dev);
        }
        if res < 0 {
            mknod_error(&name);
            return;
        }
        if !self.opts.no_chown_flag {
            let uid = if self.opts.set_owner_flag {
                self.opts.set_owner
            } else {
                file_hdr.uid
            };
            let gid = if self.opts.set_group_flag {
                self.opts.set_group
            } else {
                file_hdr.gid
            };
            if ffi::chown(&name, uid as i64, gid as i64) < 0 && ffi::errno() != 1 {
                chown_error_details(&name, uid, gid);
            }
        }
        let _ = p;
        if fs::set_permissions(p, fs::Permissions::from_mode(file_hdr.mode & 0o7777)).is_err() {
            chmod_error_details(&name, file_hdr.mode);
        }
        if self.opts.retain_time_flag {
            self.set_file_times(-1, &name, file_hdr.mtime, file_hdr.mtime, false);
        }
    }

    fn get_link_name(&mut self, file_hdr: &FileHdr, fd_in: i32) -> Option<Vec<u8>> {
        if file_hdr.filesize < 0 || file_hdr.filesize as u64 > usize::MAX as u64 - 1 {
            let mut m = quotearg(&file_hdr.name, true);
            m.extend_from_slice(b": stored filename length is out of range");
            error_msg(&m);
            return None;
        }
        let n = file_hdr.filesize as usize;
        let mut link_name = self.tape_read_vec(fd_in, n);
        link_name.push(0);
        self.tape_skip_padding_in(fd_in, file_hdr.filesize as u64);
        link_name.pop();
        Some(link_name)
    }

    fn symlink_placeholder(&mut self, oldpath: &[u8], newpath: &[u8], file_stat: &FileHdr) -> i32 {
        let p = Path::new(OsStr::from_bytes(newpath));
        let mut res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o0)
            .open(p)
            .map(|_| 0)
            .unwrap_or_else(|e| -(e.raw_os_error().unwrap_or(1)));
        if res < 0 && self.opts.create_dir_flag {
            self.create_all_directories(newpath);
            res = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o0)
                .open(p)
                .map(|_| 0)
                .unwrap_or_else(|e| -(e.raw_os_error().unwrap_or(1)));
        }
        if res < 0 {
            open_error(newpath);
            return -1;
        }
        // fstat the placeholder
        let md = match fs::metadata(p) {
            Ok(m) => m,
            Err(e) => {
                ffi::set_errno_override(e.raw_os_error().unwrap_or(0));
                stat_error(newpath);
                return -1;
            }
        };
        let st = meta_to_stat(&md);
        self.delayed_links.push(DelayedLink {
            dev: st.dev,
            ino: st.ino,
            uid: file_stat.uid,
            gid: file_stat.gid,
            mtime: file_stat.mtime,
            target: newpath.to_vec(),
            source: oldpath.to_vec(),
        });
        0
    }

    fn replace_symlink_placeholders(&mut self) {
        let links = std::mem::take(&mut self.delayed_links);
        for dl in links {
            let p = Path::new(OsStr::from_bytes(&dl.target));
            if let Ok(md) = fs::symlink_metadata(p) {
                let st = meta_to_stat(&md);
                if st.dev == dl.dev && st.ino == dl.ino {
                    if fs::remove_file(p).is_err() {
                        unlink_error(&dl.target);
                        continue;
                    }
                    let res = std::os::unix::fs::symlink(OsStr::from_bytes(&dl.source), p);
                    let mut r = match res {
                        Ok(()) => 0,
                        Err(e) => -(e.raw_os_error().unwrap_or(1)),
                    };
                    if r < 0 && self.opts.create_dir_flag {
                        self.create_all_directories(&dl.target);
                        r = match std::os::unix::fs::symlink(OsStr::from_bytes(&dl.source), p) {
                            Ok(()) => 0,
                            Err(e) => -(e.raw_os_error().unwrap_or(1)),
                        };
                    }
                    if r < 0 {
                        symlink_error(&dl.source, &dl.target);
                    } else {
                        if !self.opts.no_chown_flag {
                            let uid = if self.opts.set_owner_flag {
                                self.opts.set_owner
                            } else {
                                dl.uid
                            };
                            let gid = if self.opts.set_group_flag {
                                self.opts.set_group
                            } else {
                                dl.gid
                            };
                            if ffi::lchown(&dl.target, uid as i64, gid as i64) < 0
                                && ffi::errno() != 1
                            {
                                chown_error_details(&dl.target, uid, gid);
                            }
                        }
                        if self.opts.retain_time_flag {
                            self.set_file_times(-1, &dl.target, dl.mtime, dl.mtime, true);
                        }
                    }
                }
            }
        }
    }

    fn copyin_link(&mut self, file_hdr: &mut FileHdr, fd_in: i32) {
        let link_name: Vec<u8>;
        if self.opts.archive_format != Fmt::Tar && self.opts.archive_format != Fmt::Ustar {
            if self.opts.to_stdout_option {
                self.tape_toss(fd_in, file_hdr.filesize.max(0) as u64);
                self.tape_skip_padding_in(fd_in, file_hdr.filesize.max(0) as u64);
                return;
            }
            match self.get_link_name(file_hdr, fd_in) {
                Some(l) => link_name = l,
                None => return,
            }
        } else {
            if self.opts.to_stdout_option {
                return;
            }
            link_name = file_hdr.tar_linkname.clone().unwrap_or_default();
        }

        if self.opts.no_abs_paths_flag {
            self.symlink_placeholder(&link_name, &file_hdr.name.clone(), file_hdr);
        } else {
            let name = file_hdr.name.clone();
            let p = Path::new(OsStr::from_bytes(&name));
            let res = std::os::unix::fs::symlink(OsStr::from_bytes(&link_name), p);
            let mut r = match res {
                Ok(()) => 0,
                Err(e) => -(e.raw_os_error().unwrap_or(1)),
            };
            if r < 0 && self.opts.create_dir_flag {
                self.create_all_directories(&name);
                r = match std::os::unix::fs::symlink(OsStr::from_bytes(&link_name), p) {
                    Ok(()) => 0,
                    Err(e) => -(e.raw_os_error().unwrap_or(1)),
                };
            }
            if r < 0 {
                symlink_error(&link_name, &name);
            } else if !self.opts.no_chown_flag {
                let uid = if self.opts.set_owner_flag {
                    self.opts.set_owner
                } else {
                    file_hdr.uid
                };
                let gid = if self.opts.set_group_flag {
                    self.opts.set_group
                } else {
                    file_hdr.gid
                };
                if ffi::lchown(&name, uid as i64, gid as i64) < 0 && ffi::errno() != 1 {
                    chown_error_details(&name, uid, gid);
                }
            }
            if self.opts.retain_time_flag {
                self.set_file_times(-1, &name, file_hdr.mtime, file_hdr.mtime, true);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* Header output (copyout.c / tar.c)                                   */
/* ------------------------------------------------------------------ */

impl Engine {
    /// to_ascii_or_warn: warn "truncating FIELD" when value doesn't fit
    /// and CPIO_WARN_TRUNCATE is set.
    fn ta_warn(
        &self,
        buf: &mut [u8],
        v: u64,
        digits: usize,
        logbase: u32,
        field: &[u8],
        name: &[u8],
    ) {
        if to_ascii(buf, v, digits, logbase, false) && self.opts.warn_option & WARN_TRUNCATE != 0 {
            let mut m = quotearg(name, true);
            m.extend_from_slice(b": truncating ");
            m.extend_from_slice(field);
            error_msg(&m);
        }
    }

    /// field_width_error: "NAME: value FIELD VALUE out of allowed range 0..MAX"
    fn field_width_error(
        &self,
        name: &[u8],
        field: &[u8],
        value: u64,
        digits: usize,
        logbase: u32,
    ) {
        let bits = digits.saturating_sub(1) as u64 * logbase as u64;
        let max = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let mut m = quotearg(name, true);
        m.extend_from_slice(b": value ");
        m.extend_from_slice(field);
        m.push(b' ');
        m.extend_from_slice(value.to_string().as_bytes());
        m.extend_from_slice(b" out of allowed range 0..");
        m.extend_from_slice(max.to_string().as_bytes());
        error_msg(&m);
    }

    /// to_ascii_or_error — returns true on overflow (after reporting).
    fn ta_error(
        &self,
        buf: &mut [u8],
        v: u64,
        digits: usize,
        logbase: u32,
        field: &[u8],
        name: &[u8],
    ) -> bool {
        if to_ascii(buf, v, digits, logbase, false) {
            self.field_width_error(name, field, v, digits, logbase);
            true
        } else {
            false
        }
    }

    /// write_out_new_ascii_header — magic "070701"/"070702".
    fn write_out_new_ascii_header(&mut self, magic: &[u8; 6], h: &FileHdr, fd: i32) -> bool {
        let mut hdr = [0u8; 110];
        hdr[..6].copy_from_slice(magic);
        let name = h.name.clone();
        let mut p = 6usize;
        macro_rules! field {
            ($v:expr, $d:expr, $lb:expr, $f:expr, $warn:expr) => {{
                let s = &mut hdr[p..p + $d];
                if $warn {
                    self.ta_warn(s, $v, $d, $lb, $f, &name);
                } else if self.ta_error(s, $v, $d, $lb, $f, &name) {
                    return true;
                }
                p += $d;
            }};
        }
        field!(h.ino, 8, 4, b"inode number", true);
        field!(h.mode as u64, 8, 4, b"file mode", true);
        field!(h.uid as u64, 8, 4, b"uid", true);
        field!(h.gid as u64, 8, 4, b"gid", true);
        field!(h.nlink, 8, 4, b"number of links", true);
        field!(h.mtime as u64, 8, 4, b"modification time", true);
        field!(h.filesize as u64, 8, 4, b"file size", false);
        field!(h.dev_maj, 8, 4, b"device major number", false);
        field!(h.dev_min, 8, 4, b"device minor number", false);
        field!(h.rdev_maj, 8, 4, b"rdev major", false);
        field!(h.rdev_min, 8, 4, b"rdev minor", false);
        field!(h.namesize as u64, 8, 4, b"name size", false);
        // checksum last field
        let s = &mut hdr[p..p + 8];
        to_ascii(s, h.chksum as u64, 8, 4, false);
        self.tape_write(fd, &hdr);
        self.tape_write(fd, &h.name);
        self.tape_write(fd, &[0]);
        self.tape_pad_output(fd, h.namesize as u64 + 110);
        false
    }

    /// write_out_old_ascii_header — 76-byte odc header.
    fn write_out_old_ascii_header(&mut self, dev: u64, rdev: u64, h: &FileHdr, fd: i32) -> bool {
        let mut hdr = [0u8; 76];
        let name = h.name.clone();
        let mut p: usize;
        macro_rules! field {
            ($v:expr, $d:expr, $lb:expr, $f:expr, $warn:expr) => {{
                let s = &mut hdr[p..p + $d];
                if $warn {
                    self.ta_warn(s, $v, $d, $lb, $f, &name);
                } else if self.ta_error(s, $v, $d, $lb, $f, &name) {
                    return true;
                }
                p += $d;
            }};
        }
        // magic written as octal value 070707 in 6 digits
        {
            let s = &mut hdr[0..6];
            to_ascii(s, 0o70707, 6, 3, false);
        }
        p = 6;
        field!(dev, 6, 3, b"device number", true);
        field!(h.ino, 6, 3, b"inode number", true);
        field!(h.mode as u64, 6, 3, b"file mode", true);
        field!(h.uid as u64, 6, 3, b"uid", true);
        field!(h.gid as u64, 6, 3, b"gid", true);
        field!(h.nlink, 6, 3, b"number of links", true);
        field!(rdev, 6, 3, b"rdev", true);
        field!(h.mtime as u64, 11, 3, b"modification time", true);
        field!(h.namesize as u64, 6, 3, b"name size", false);
        field!(h.filesize as u64, 11, 3, b"file size", false);
        let _ = p;
        self.tape_write(fd, &hdr);
        self.tape_write(fd, &h.name);
        self.tape_write(fd, &[0]);
        false
    }

    /// hp_compute_dev
    fn hp_compute_dev(&self, h: &mut FileHdr) -> (u64, u64) {
        match h.mode & CP_IFMT {
            CP_IFCHR | CP_IFBLK | CP_IFSOCK | CP_IFIFO => {
                h.filesize = gnu_dev_makedev(h.rdev_maj, h.rdev_min) as i64;
                (gnu_dev_makedev(0, 1), gnu_dev_makedev(0, 1))
            }
            _ => (
                gnu_dev_makedev(h.dev_maj, h.dev_min),
                gnu_dev_makedev(h.rdev_maj, h.rdev_min),
            ),
        }
    }
}

/* ------------------------------------------------------------------ */
/* Remaining header writers + tar                                       */
/* ------------------------------------------------------------------ */

const TARNAMESIZE: usize = 100;
const TARLINKNAMESIZE: usize = 100;
const TARPREFIXSIZE: usize = 155;
const TARRECORDSIZE: usize = 512;

fn split_long_name(name: &[u8], length: usize) -> usize {
    let length = length.min(TARPREFIXSIZE + 2);
    let mut i = length.saturating_sub(1);
    while i > 0 {
        if name[i] == b'/' {
            break;
        }
        i -= 1;
    }
    i
}

impl Engine {
    /// write_out_binary_header — 26-byte old_cpio_header.
    fn write_out_binary_header(&mut self, rdev: u64, h: &mut FileHdr, fd: i32) -> bool {
        let mut hdr = [0u8; 26];
        let name = h.name.clone();
        let dev = gnu_dev_makedev(h.dev_maj, h.dev_min);
        // c_dev is u16: truncate silently
        hdr[0..2].copy_from_slice(&0o70707u16.to_le_bytes());
        hdr[2..4].copy_from_slice(&(dev as u16).to_le_bytes());
        hdr[4..6].copy_from_slice(&(h.ino as u16).to_le_bytes());
        hdr[6..8].copy_from_slice(&(h.mode as u16).to_le_bytes());
        hdr[8..10].copy_from_slice(&(h.uid as u16).to_le_bytes());
        hdr[10..12].copy_from_slice(&(h.gid as u16).to_le_bytes());
        hdr[12..14].copy_from_slice(&(h.nlink as u16).to_le_bytes());
        hdr[14..16].copy_from_slice(&(rdev as u16).to_le_bytes());
        let mt = h.mtime as u64;
        hdr[16..18].copy_from_slice(&((mt >> 16) as u16).to_le_bytes());
        hdr[18..20].copy_from_slice(&(mt as u16).to_le_bytes());
        hdr[20..22].copy_from_slice(&(h.namesize as u16).to_le_bytes());
        let fs = h.filesize as u64;
        hdr[22..24].copy_from_slice(&((fs >> 16) as u16).to_le_bytes());
        hdr[24..26].copy_from_slice(&(fs as u16).to_le_bytes());

        // range checks (return true = abort write)
        if h.namesize > 0xFFFF {
            self.field_width_error_bin(&name, b"name size", h.namesize as u64, 0xFFFF);
            return true;
        }
        if fs > 0xFFFF_FFFF {
            self.field_width_error_bin(&name, b"file size", h.namesize as u64, 0xFFFF_FFFF);
            return true;
        }
        if h.ino >> 16 != 0 && self.opts.warn_option & WARN_TRUNCATE != 0 {
            let mut m = quotearg(&name, true);
            m.extend_from_slice(b": truncating inode number");
            error_msg(&m);
        }
        if (h.mode as u64) != ((h.mode as u16) as u64) && self.opts.warn_option & WARN_TRUNCATE != 0
        {
            let mut m = quotearg(&name, true);
            m.extend_from_slice(b": truncating file mode");
            error_msg(&m);
        }
        if h.uid >> 16 != 0 && self.opts.warn_option & WARN_TRUNCATE != 0 {
            let mut m = quotearg(&name, true);
            m.extend_from_slice(b": truncating uid");
            error_msg(&m);
        }
        if h.gid >> 16 != 0 && self.opts.warn_option & WARN_TRUNCATE != 0 {
            let mut m = quotearg(&name, true);
            m.extend_from_slice(b": truncating gid");
            error_msg(&m);
        }
        if h.nlink >> 16 != 0 && self.opts.warn_option & WARN_TRUNCATE != 0 {
            let mut m = quotearg(&name, true);
            m.extend_from_slice(b": truncating number of links");
            error_msg(&m);
        }
        self.tape_write(fd, &hdr);
        self.tape_write(fd, &h.name);
        self.tape_write(fd, &[0]);
        self.tape_pad_output(fd, h.namesize as u64 + 26);
        false
    }

    /// "%s: value %s %s out of allowed range 0..%u" (binary header errors)
    fn field_width_error_bin(&self, name: &[u8], field: &[u8], value: u64, max: u64) {
        let mut m = quotearg(name, true);
        m.extend_from_slice(b": value ");
        m.extend_from_slice(field);
        m.push(b' ');
        m.extend_from_slice(value.to_string().as_bytes());
        m.extend_from_slice(b" out of allowed range 0..");
        m.extend_from_slice(max.to_string().as_bytes());
        error_msg(&m);
    }

    /// tar_checksum — sum of 512 bytes, chksum field counted as spaces.
    fn tar_checksum(hdr: &[u8; TARRECORDSIZE]) -> u32 {
        let mut sum: u32 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            if (148..156).contains(&i) {
                sum += b' ' as u32;
            } else {
                sum += b as u32;
            }
        }
        sum
    }

    /// write_out_tar_header
    fn write_out_tar_header(&mut self, h: &FileHdr, fd: i32) -> bool {
        let mut tar = [0u8; TARRECORDSIZE];
        let name = h.name.clone();
        let name_str = &name[..]; // no NUL inside
        if name_str.len() <= TARNAMESIZE {
            tar[..name_str.len()].copy_from_slice(name_str);
        } else {
            let prefix_len = split_long_name(name_str, name_str.len());
            tar[345..345 + prefix_len].copy_from_slice(&name_str[..prefix_len]);
            let n = name_str.len() - prefix_len - 1;
            tar[..n.min(TARNAMESIZE)].copy_from_slice(&name_str[prefix_len + 1..]);
        }

        // octal fields with NUL terminator (to_ascii nul=true → digits-1 + NUL)
        // field names for errors are the tar_hdr member names
        fn terr(
            eng: &Engine,
            tar: &mut [u8; TARRECORDSIZE],
            off: usize,
            digits: usize,
            val: u64,
            field: &[u8],
            name: &[u8],
        ) -> bool {
            if to_ascii(&mut tar[off..off + digits], val, digits, 3, true) {
                eng.field_width_error_tar(name, field, val, digits);
                return true;
            }
            false
        }
        macro_rules! fld {
            ($off:expr, $val:expr, $digits:expr, $f:expr) => {{
                if terr(self, &mut tar, $off, $digits, $val, $f, &name) {
                    return true;
                }
            }};
        }
        fld!(100, (h.mode & MODE_ALL) as u64, 8, b"mode");
        fld!(108, h.uid as u64, 8, b"uid");
        fld!(116, h.gid as u64, 8, b"gid");
        fld!(124, h.filesize.max(0) as u64, 12, b"size");
        fld!(136, h.mtime.max(0) as u64, 12, b"mtime");

        let ftype = h.mode & CP_IFMT;
        match ftype {
            CP_IFREG => {
                if let Some(lnk) = &h.tar_linkname {
                    let n = lnk.len().min(TARLINKNAMESIZE);
                    tar[157..157 + n].copy_from_slice(&lnk[..n]);
                    tar[156] = b'1';
                    // size = 0
                    let mut z = [0u8; 12];
                    to_ascii(&mut z, 0, 12, 3, true);
                    tar[124..136].copy_from_slice(&z);
                } else {
                    tar[156] = b'0';
                }
            }
            CP_IFDIR => tar[156] = b'5',
            CP_IFCHR => tar[156] = b'3',
            CP_IFBLK => tar[156] = b'4',
            CP_IFIFO => tar[156] = b'6',
            CP_IFLNK => {
                tar[156] = b'2';
                if let Some(lnk) = &h.tar_linkname {
                    let n = lnk.len().min(TARLINKNAMESIZE);
                    tar[157..157 + n].copy_from_slice(&lnk[..n]);
                }
                let mut z = [0u8; 12];
                to_ascii(&mut z, 0, 12, 3, true);
                tar[124..136].copy_from_slice(&z);
            }
            _ => tar[156] = b'0',
        }

        if self.opts.archive_format == Fmt::Ustar {
            tar[257..263].copy_from_slice(b"ustar\0");
            tar[263..265].copy_from_slice(b"00");
            let u = getuser(h.uid);
            let n = u.len().min(31);
            tar[265..265 + n].copy_from_slice(&u[..n]);
            let g = getgroup(h.gid);
            let n = g.len().min(31);
            tar[297..297 + n].copy_from_slice(&g[..n]);
            fld!(329, h.rdev_maj, 8, b"devmajor");
            fld!(337, h.rdev_min, 8, b"devminor");
        }

        let cksum = Self::tar_checksum(&tar);
        let mut cz = [0u8; 8];
        to_ascii(&mut cz, cksum as u64, 8, 3, true);
        tar[148..156].copy_from_slice(&cz);

        self.tape_write(fd, &tar);
        false
    }

    fn field_width_error_tar(&self, name: &[u8], field: &[u8], value: u64, digits: usize) {
        // "%s: value %s %s out of allowed range 0..%s" with octal max
        let max = if digits * 3 < 64 {
            (1u64 << (digits * 3)) - 1
        } else {
            u64::MAX
        };
        let mut m = quotearg(name, true);
        m.extend_from_slice(b": value ");
        m.extend_from_slice(field);
        m.push(b' ');
        m.extend_from_slice(value.to_string().as_bytes());
        m.extend_from_slice(b" out of allowed range 0..");
        m.extend_from_slice(max.to_string().as_bytes());
        error_msg(&m);
    }

    /// is_tar_filename_too_long
    fn is_tar_filename_too_long(&self, name: &[u8]) -> bool {
        let whole = name.len();
        if whole <= TARNAMESIZE {
            return false;
        }
        if self.opts.archive_format != Fmt::Ustar {
            return true;
        }
        if whole > TARNAMESIZE + TARPREFIXSIZE + 1 {
            return true;
        }
        let prefix_len = split_long_name(name, whole);
        prefix_len == 0 || whole - prefix_len - 1 > TARNAMESIZE
    }

    /// write_out_header — returns true if the write failed.
    fn write_out_header(&mut self, h: &mut FileHdr, fd: i32) -> bool {
        match self.opts.archive_format {
            Fmt::NewAscii => self.write_out_new_ascii_header(b"070701", h, fd),
            Fmt::CrcAscii => self.write_out_new_ascii_header(b"070702", h, fd),
            Fmt::OldAscii => {
                let dev = gnu_dev_makedev(h.dev_maj, h.dev_min);
                let rdev = gnu_dev_makedev(h.rdev_maj, h.rdev_min);
                self.write_out_old_ascii_header(dev, rdev, h, fd)
            }
            Fmt::HpOldAscii => {
                let (dev, rdev) = self.hp_compute_dev(h);
                self.write_out_old_ascii_header(dev, rdev, h, fd)
            }
            Fmt::Tar | Fmt::Ustar => {
                if self.is_tar_filename_too_long(&h.name) {
                    let mut m = h.name.clone();
                    m.extend_from_slice(b": file name too long");
                    // C: error(0,0,"%s: file name too long", c_name) raw name
                    let mut full = Vec::new();
                    full.extend_from_slice(&h.name);
                    full.extend_from_slice(b": file name too long");
                    let _ = m;
                    error_msg(&full);
                    return true;
                }
                self.write_out_tar_header(h, fd)
            }
            Fmt::Binary => {
                let rdev = gnu_dev_makedev(h.rdev_maj, h.rdev_min);
                self.write_out_binary_header(rdev, h, fd)
            }
            Fmt::HpBinary => {
                let (_dev, rdev) = self.hp_compute_dev(h);
                self.write_out_binary_header(rdev, h, fd)
            }
            Fmt::Unknown => false,
        }
    }
}

/* ------------------------------------------------------------------ */
/* Header input (copyin.c)                                             */
/* ------------------------------------------------------------------ */

impl Engine {
    fn read_name_from_file(&mut self, h: &mut FileHdr, fd: i32, len: u64) {
        if len == 0 {
            error_msg(b"malformed header: file name of zero length");
            h.namesize = 0;
            h.name = Vec::new();
        } else {
            let n = len as usize;
            let mut name = self.tape_read_vec(fd, n);
            if name.last() != Some(&0) {
                error_msg(b"malformed header: file name is not nul-terminated");
                // skip this file: namesize stays 0 so caller skips
                h.namesize = 0;
                h.name = Vec::new();
                return;
            }
            name.pop();
            h.name = name;
            h.namesize = len as usize;
        }
    }

    /// read_in_old_ascii — magic "070707" already consumed? No: C reads
    /// remaining 70 bytes (76-6) after magic.str consumed 6.
    fn read_in_old_ascii(&mut self, h: &mut FileHdr, fd: i32) {
        // fields after magic: dev,ino,mode,uid,gid,nlink,rdev,mtime,namesize,filesize
        let raw = self.tape_read_vec(fd, 70);
        let g = |off: usize, d: usize| from_octal(&raw[off..off + d]);
        let dev = g(0, 6);
        h.dev_maj = gnu_dev_major(dev);
        h.dev_min = gnu_dev_minor(dev);
        h.ino = g(6, 6);
        h.mode = g(12, 6) as u32;
        h.uid = g(18, 6) as u32;
        h.gid = g(24, 6) as u32;
        h.nlink = g(30, 6);
        let rdev = g(36, 6);
        h.rdev_maj = gnu_dev_major(rdev);
        h.rdev_min = gnu_dev_minor(rdev);
        h.mtime = g(42, 11) as i64;
        let namesize = g(53, 6);
        h.filesize = g(59, 11) as i64;
        self.read_name_from_file(h, fd, namesize);
        // HP-UX device fixup
        if matches!(h.mode & CP_IFMT, CP_IFCHR | CP_IFBLK | CP_IFSOCK | CP_IFIFO)
            && h.filesize != 0
            && h.rdev_maj == 0
            && h.rdev_min == 1
        {
            let fdev = h.filesize as u64;
            h.rdev_maj = gnu_dev_major(fdev);
            h.rdev_min = gnu_dev_minor(fdev);
            h.filesize = 0;
        }
    }

    /// read_in_new_ascii — 104 bytes after magic.
    fn read_in_new_ascii(&mut self, h: &mut FileHdr, fd: i32) {
        let raw = self.tape_read_vec(fd, 104);
        let g = |off: usize| from_hex(&raw[off..off + 8]);
        h.ino = g(0);
        h.mode = g(8) as u32;
        h.uid = g(16) as u32;
        h.gid = g(24) as u32;
        h.nlink = g(32);
        h.mtime = g(40) as i64;
        h.filesize = g(48) as i64;
        h.dev_maj = g(56);
        h.dev_min = g(64);
        h.rdev_maj = g(72);
        h.rdev_min = g(80);
        let namesize = g(88);
        h.chksum = g(96) as u32;
        self.read_name_from_file(h, fd, namesize);
        self.tape_skip_padding_in(fd, h.namesize as u64 + 110);
    }

    /// read_in_binary — 20 bytes after the 6 already read.
    fn read_in_binary(&mut self, h: &mut FileHdr, magic: &[u8; 6], fd: i32) {
        h.magic = u16::from_ne_bytes([magic[0], magic[1]]);
        let rest = self.tape_read_vec(fd, 20);
        let mut sh = [0u8; 26];
        sh[..6].copy_from_slice(magic);
        sh[6..].copy_from_slice(&rest);
        // If byte-swapped magic, swap all 13 halfwords.
        if h.magic == 0o70707u16.swap_bytes() {
            static mut WARNED: bool = false;
            unsafe {
                if !WARNED {
                    error_msg(b"warning: archive header has reverse byte-order");
                    WARNED = true;
                }
            }
            swab_array(&mut sh);
        }
        let u16at = |o: usize| u16::from_le_bytes([sh[o], sh[o + 1]]) as u64;
        let u32at = |o: usize| u32::from_le_bytes([sh[o], sh[o + 1], sh[o + 2], sh[o + 3]]) as u64;
        let _ = u32at;
        let dev = u16at(2);
        h.dev_maj = gnu_dev_major(dev);
        h.dev_min = gnu_dev_minor(dev);
        h.ino = u16at(4);
        h.mode = u16at(6) as u32;
        h.uid = u16at(8) as u32;
        h.gid = u16at(10) as u32;
        h.nlink = u16at(12);
        let rdev = u16at(14);
        h.rdev_maj = gnu_dev_major(rdev);
        h.rdev_min = gnu_dev_minor(rdev);
        h.mtime = ((u16at(16) << 16) | u16at(18)) as i64;
        h.filesize = ((u16at(22) << 16) | u16at(24)) as i64;
        let namesize = u16at(20);
        self.read_name_from_file(h, fd, namesize);
        if h.namesize % 2 == 1 {
            self.tape_toss(fd, 1);
        }
        // HP-UX device fixup
        if matches!(h.mode & CP_IFMT, CP_IFCHR | CP_IFBLK | CP_IFSOCK | CP_IFIFO)
            && h.filesize != 0
            && h.rdev_maj == 0
            && h.rdev_min == 1
        {
            let fdev = h.filesize as u64;
            h.rdev_maj = gnu_dev_major(fdev);
            h.rdev_min = gnu_dev_minor(fdev);
            h.filesize = 0;
        }
    }

    /// read_in_tar_header
    fn read_in_tar_header(&mut self, h: &mut FileHdr, fd: i32) {
        let mut tar = self.tape_read_vec(fd, TARRECORDSIZE);
        if buf_all_zeros(&tar) {
            h.set_name(TRAILER);
            h.namesize = TRAILER.len() + 1;
            return;
        }
        let mut bytes_skipped: i64 = 0;
        let mut warned = false;
        loop {
            let chksum_field = from_octal(&tar[148..156]);
            if chksum_field != Self::tar_checksum_arr(&tar) as u64 {
                if !warned {
                    error_msg(b"invalid header: checksum error");
                    warned = true;
                }
                // slide window by 1 byte
                tar.copy_within(1..TARRECORDSIZE, 0);
                let b = self.tape_read_vec(fd, 1);
                tar[TARRECORDSIZE - 1] = b[0];
                bytes_skipped += 1;
                continue;
            }
            // name: prefix/name for ustar
            let raw_name = cstr_field(&tar[0..TARNAMESIZE]);
            let prefix = cstr_field(&tar[345..345 + TARPREFIXSIZE]);
            let full_name: Vec<u8> = if self.opts.archive_format == Fmt::Ustar && !prefix.is_empty()
            {
                let mut v = prefix.clone();
                v.push(b'/');
                v.extend_from_slice(&raw_name);
                v
            } else {
                raw_name
            };
            h.set_name(&full_name);
            h.nlink = 1;
            h.mode = (from_octal(&tar[100..108]) as u32) & 0o7777;
            // ustar uname/gname lookup unless numeric_uid
            if self.opts.archive_format == Fmt::Ustar && !self.opts.numeric_uid {
                let uname = cstr_field(&tar[265..265 + 32]);
                if let Some(u) = getuidbyname(&uname) {
                    h.uid = u;
                } else {
                    h.uid = from_octal(&tar[108..116]) as u32;
                }
                let gname = cstr_field(&tar[297..297 + 32]);
                if let Some(g) = getgidbyname(&gname) {
                    h.gid = g;
                } else {
                    h.gid = from_octal(&tar[116..124]) as u32;
                }
            } else {
                h.uid = from_octal(&tar[108..116]) as u32;
                h.gid = from_octal(&tar[116..124]) as u32;
            }
            h.filesize = from_octal(&tar[124..136]) as i64;
            h.mtime = from_octal(&tar[136..148]) as i64;
            h.rdev_maj = from_octal(&tar[329..337]);
            h.rdev_min = from_octal(&tar[337..345]);
            h.tar_linkname = None;
            let linkname = cstr_field(&tar[157..157 + TARLINKNAMESIZE]);
            match tar[156] {
                b'0' | b'7' => {
                    h.mode |= CP_IFREG;
                }
                b'5' => h.mode |= CP_IFDIR,
                b'3' => {
                    h.mode |= CP_IFCHR;
                    h.tar_linkname = Some(linkname);
                    h.filesize = 0;
                }
                b'4' => {
                    h.mode |= CP_IFBLK;
                    h.tar_linkname = Some(linkname);
                    h.filesize = 0;
                }
                b'6' => {
                    h.mode |= CP_IFIFO;
                    h.tar_linkname = Some(linkname);
                    h.filesize = 0;
                }
                b'2' => {
                    h.mode |= CP_IFLNK;
                    h.tar_linkname = Some(linkname);
                    h.filesize = 0;
                }
                b'1' => {
                    h.mode |= CP_IFREG;
                    h.tar_linkname = Some(linkname);
                    h.filesize = 0;
                }
                _ => {
                    // AREGTYPE ('\0') and unknown: dir iff name ends '/'
                    // C checks c_name[c_namesize-1] which is the NUL —
                    // replicate: virtual name has trailing NUL so the
                    // check is on the byte before it? See note below.
                    let idx = h.namesize.saturating_sub(1);
                    let ch = if idx < h.name.len() { h.name[idx] } else { 0 };
                    if ch == b'/' {
                        h.mode |= CP_IFDIR;
                    } else {
                        h.mode |= CP_IFREG;
                    }
                }
            }
            break;
        }
        if bytes_skipped > 0 {
            warn_junk_bytes(bytes_skipped);
        }
    }

    fn tar_checksum_arr(tar: &[u8]) -> u32 {
        let mut sum: u32 = 0;
        for (i, &b) in tar.iter().enumerate() {
            if (148..156).contains(&i) {
                sum += b' ' as u32;
            } else {
                sum += b as u32;
            }
        }
        sum
    }

    /// read_in_header
    fn read_in_header(&mut self, h: &mut FileHdr, fd: i32) {
        let mut bytes_skipped: i64 = 0;
        if self.opts.archive_format == Fmt::Unknown {
            loop {
                let tmp = self.tape_peek(fd, 512);
                if tmp.len() < 6 {
                    fatal(b"premature end of archive");
                }
                if tmp.starts_with(b"070701") {
                    self.opts.archive_format = Fmt::NewAscii;
                } else if tmp.starts_with(b"070707") {
                    self.opts.archive_format = Fmt::OldAscii;
                } else if tmp.starts_with(b"070702") {
                    self.opts.archive_format = Fmt::CrcAscii;
                    self.crc_i_flag = true;
                } else {
                    let us = u16::from_ne_bytes([tmp[0], tmp[1]]);
                    if us == 0o70707 || us == 0o70707u16.swap_bytes() {
                        self.opts.archive_format = Fmt::Binary;
                    } else if tmp.len() >= 512 {
                        // is_tar_header check
                        let chk = from_octal(&tmp[148..156]);
                        if chk == Self::tar_checksum_arr(&tmp[..512]) as u64 {
                            let magic = &tmp[257..263];
                            if magic.starts_with(b"ustar") {
                                self.opts.archive_format = Fmt::Ustar;
                            } else {
                                self.opts.archive_format = Fmt::Tar;
                            }
                        }
                    }
                    if self.opts.archive_format == Fmt::Unknown {
                        // consume 1 byte
                        let b = self.tape_read_vec(fd, 1);
                        let _ = b;
                        bytes_skipped += 1;
                        continue;
                    }
                }
                break;
            }
        }

        if self.opts.archive_format == Fmt::Tar || self.opts.archive_format == Fmt::Ustar {
            if bytes_skipped > 0 {
                warn_junk_bytes(bytes_skipped);
            }
            self.read_in_tar_header(h, fd);
            return;
        }

        h.tar_linkname = None;
        // sliding 6-byte magic window
        let mut magic = self.tape_read_vec(fd, 6);
        loop {
            let matched = match self.opts.archive_format {
                Fmt::NewAscii => magic.starts_with(b"070701"),
                Fmt::CrcAscii => magic.starts_with(b"070702"),
                Fmt::OldAscii | Fmt::HpOldAscii => magic.starts_with(b"070707"),
                Fmt::Binary | Fmt::HpBinary => {
                    let us = u16::from_ne_bytes([magic[0], magic[1]]);
                    us == 0o70707 || us == 0o70707u16.swap_bytes()
                }
                _ => false,
            };
            if matched {
                if bytes_skipped > 0 {
                    warn_junk_bytes(bytes_skipped);
                }
                match self.opts.archive_format {
                    Fmt::NewAscii | Fmt::CrcAscii => {
                        h.magic = if self.opts.archive_format == Fmt::NewAscii {
                            0o70701
                        } else {
                            0o70702
                        };
                        self.read_in_new_ascii(h, fd);
                    }
                    Fmt::OldAscii | Fmt::HpOldAscii => {
                        h.magic = 0o70707;
                        self.read_in_old_ascii(h, fd);
                    }
                    Fmt::Binary | Fmt::HpBinary => {
                        h.magic = 0o70707;
                        let mut mg = [0u8; 6];
                        mg.copy_from_slice(&magic);
                        self.read_in_binary(h, &mg, fd);
                    }
                    _ => {}
                }
                break;
            }
            bytes_skipped += 1;
            magic.copy_within(1..6, 0);
            let b = self.tape_read_vec(fd, 1);
            magic[5] = b[0];
        }
    }
}

fn cstr_field(f: &[u8]) -> Vec<u8> {
    let end = f.iter().position(|&b| b == 0).unwrap_or(f.len());
    f[..end].to_vec()
}

fn warn_junk_bytes(n: i64) {
    let mut m = b"warning: skipped ".to_vec();
    m.extend_from_slice(n.to_string().as_bytes());
    m.extend_from_slice(if n == 1 {
        b" byte of junk"
    } else {
        b" bytes of junk"
    });
    error_msg(&m);
}

/* ------------------------------------------------------------------ */
/* list_file / long_format (copyin.c -t)                               */
/* ------------------------------------------------------------------ */

impl Engine {
    fn current_timespec(&mut self) -> (i64, i64) {
        if self.current_time_sec == 0 {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            self.current_time_sec = t.as_secs() as i64;
            self.current_time_nsec = t.subsec_nanos() as i64;
        }
        (self.current_time_sec, self.current_time_nsec)
    }

    fn list_file(&mut self, h: &mut FileHdr, fd_in: i32) {
        if self.opts.verbose_flag {
            if h.mode & CP_IFMT == CP_IFLNK {
                if self.opts.archive_format != Fmt::Tar && self.opts.archive_format != Fmt::Ustar {
                    if let Some(link_name) = self.get_link_name(h, fd_in) {
                        self.long_format(h, Some(&link_name));
                    }
                } else {
                    let ln = h.tar_linkname.clone();
                    self.long_format(h, ln.as_deref());
                }
                return;
            }
            self.long_format(h, None);
        } else {
            let mut out = h.name.clone();
            out.push(self.opts.name_end);
            stdout_write(&out);
        }
        self.crc = 0;
        self.tape_toss(fd_in, h.filesize.max(0) as u64);
        self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
        if self.opts.only_verify_crc_flag {
            // Symlinks already returned above (no checksum).
            if self.crc_i_flag && self.crc != h.chksum {
                let mut m = h.name.clone();
                m.extend_from_slice(b": checksum error (0x");
                m.extend_from_slice(format!("{:x}", self.crc).as_bytes());
                m.extend_from_slice(b", should be 0x");
                m.extend_from_slice(format!("{:x}", h.chksum).as_bytes());
                m.push(b')');
                error_msg(&m);
            }
        }
    }

    /// long_format — ls-style listing line (copyin.c).
    fn long_format(&mut self, h: &FileHdr, link_name: Option<&[u8]>) {
        let mbuf = mode_string(h.mode);
        let (cts, ctn) = self.current_timespec();
        // six_months_ago = current_time - 31556952/2 (timespec)
        let sm_sec = cts - 31556952 / 2;
        // when_timespec = (mtime, 0)
        let when = h.mtime;
        // ctime() in local time; tbuf is 26 bytes incl "\n\0".
        let mut tbuf = ffi::ctime(when);
        // If file appears in future, update current time.
        if (cts, ctn) < (when, 0) {
            self.current_time_sec = 0;
        }
        let (cts2, ctn2) = self.current_timespec();
        // recent iff six_months_ago < when_ts && when_ts < current
        let recent = (sm_sec, ctn) < (when, 0) && (when, 0) < (cts2, ctn2);
        if !recent {
            // memcpy(tbuf+11, tbuf+19, 5): copy " yyyy" over the time.
            let yr: [u8; 5] = tbuf[19..24].try_into().unwrap();
            tbuf[11..16].copy_from_slice(&yr);
        }
        tbuf[16] = b' ';
        tbuf[17] = 0;
        let mut out = Vec::new();
        out.extend_from_slice(&mbuf[..10]);
        out.push(b' ');
        out.extend_from_slice(format!("{:3} ", h.nlink).as_bytes());
        if self.opts.numeric_uid {
            out.extend_from_slice(format!("{:<8} {:<8} ", h.uid, h.gid).as_bytes());
        } else {
            let u = getuser(h.uid);
            let g = getgroup(h.gid);
            pad_trunc8(&mut out, &u);
            out.push(b' ');
            pad_trunc8(&mut out, &g);
            out.push(b' ');
        }
        if h.mode & CP_IFMT == CP_IFCHR || h.mode & CP_IFMT == CP_IFBLK {
            out.extend_from_slice(format!("{:3}, {:3} ", h.rdev_maj, h.rdev_min).as_bytes());
        } else {
            out.extend_from_slice(format!("{:8} ", h.filesize.max(0)).as_bytes());
        }
        // printf("%s", tbuf+4): bytes 4..17 (17 is NUL).
        out.extend_from_slice(&tbuf[4..17]);
        out.extend_from_slice(&quotearg(&h.name, false));
        if let Some(ln) = link_name {
            out.extend_from_slice(b" -> ");
            out.extend_from_slice(&quotearg(ln, false));
        }
        out.push(b'\n');
        stdout_write(&out);
    }
}

/// `%-8.8s`: left-justify, pad to 8, truncate to 8 bytes.
fn pad_trunc8(out: &mut Vec<u8>, s: &[u8]) {
    let n = s.len().min(8);
    out.extend_from_slice(&s[..n]);
    for _ in n..8 {
        out.push(b' ');
    }
}

/* ------------------------------------------------------------------ */
/* Name-list input (dstring.c ds_fgetstr over stdin)                   */
/* ------------------------------------------------------------------ */

impl Engine {
    fn stdin_names_fill(&mut self) {
        if self.stdin_names.is_none() {
            let mut data = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match std::io::stdin().read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&buf[..n]),
                }
            }
            self.stdin_names = Some(data);
            self.stdin_pos = 0;
        }
    }

    /// ds_fgetstr(stdin, eos): bytes up to eos or EOF; None at EOF with
    /// no bytes read.
    fn ds_fgetstr_stdin(&mut self, eos: u8) -> Option<Vec<u8>> {
        self.stdin_names_fill();
        let data = self.stdin_names.as_ref().unwrap();
        let start = self.stdin_pos;
        let mut i = start;
        while i < data.len() && data[i] != eos {
            i += 1;
        }
        let consumed = i - start + usize::from(i < data.len());
        let out = data[start..i].to_vec();
        self.stdin_pos = start + consumed;
        if out.is_empty() && start >= data.len() {
            None
        } else {
            Some(out)
        }
    }

    /// ds_fgetstr over an already-open File (pattern/rename batch files).
    /// Returns None only at EOF with zero bytes read.
    fn ds_fgetstr_file(f: &mut File, eos: u8) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut hit_eos = false;
        let mut b = [0u8; 1];
        loop {
            match f.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if b[0] == eos {
                        hit_eos = true;
                        break;
                    }
                    out.push(b[0]);
                }
            }
        }
        if out.is_empty() && !hit_eos {
            None
        } else {
            Some(out)
        }
    }
}

/* ------------------------------------------------------------------ */
/* change_dir / open_archive / prepare_append                          */
/* ------------------------------------------------------------------ */

impl Engine {
    fn change_dir(&mut self) {
        if let Some(dir) = self.opts.change_directory.clone() {
            let p = Path::new(OsStr::from_bytes(&dir));
            if fs::create_dir_all(p).is_err() && self.opts.create_dir_flag {
                // make_path with interdir warning
                self.make_path(&dir, self.opts.warn_option & WARN_INTERDIR != 0);
            }
            if fs::create_dir_all(p).is_ok() || Path::new(p).is_dir() {
                if std::env::set_current_dir(p).is_err() {
                    let mut m = b"cannot change to directory `".to_vec();
                    m.extend_from_slice(&dir);
                    m.push(b'\'');
                    let e = ffi::errno();
                    fatal_errno(&m, e);
                }
                return;
            }
            let mut m = b"cannot change to directory `".to_vec();
            m.extend_from_slice(&dir);
            m.push(b'\'');
            let e = ffi::errno();
            fatal_errno(&m, e);
        }
    }

    /// open_archive — opens archive_name with mode-appropriate flags.
    fn open_archive(&mut self, name: &[u8]) -> std::io::Result<i32> {
        let p = Path::new(OsStr::from_bytes(name));
        let file = match self.mode {
            Mode::CopyIn => OpenOptions::new().read(true).open(p),
            Mode::CopyOut => {
                if self.opts.append_flag {
                    OpenOptions::new().read(true).write(true).open(p)
                } else {
                    OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o666)
                        .open(p)
                }
            }
            Mode::CopyPass => OpenOptions::new().read(true).open(p),
        }?;
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
        self.archive_file = Some(file);
        Ok(fd)
    }

    /// prepare_append — reposition output to overwrite the trailer block.
    fn prepare_append(&mut self, out_fd: i32) {
        let start_of_header = self.last_header_start;
        let useful = (start_of_header.rem_euclid(self.io_block() as i64)) as usize;
        let start_of_block = start_of_header - useful as i64;
        if ffi::sys_lseek(out_fd, start_of_block, SEEK_SET) < 0 {
            fatal_errno(b"cannot seek on output", ffi::errno());
        }
        if useful > 0 {
            let mut tmp = vec![0u8; useful];
            let n = ffi::sys_read(out_fd, &mut tmp);
            if n < 0 {
                fatal_errno(b"read error", ffi::errno());
            }
            tmp.truncate(n.max(0) as usize);
            if ffi::sys_lseek(out_fd, start_of_block, SEEK_SET) < 0 {
                fatal_errno(b"cannot seek on output", ffi::errno());
            }
            self.tape_write(out_fd, &tmp);
        }
        self.input_size = 0;
        self.input_bytes = 0;
        self.in_pos = 0;
    }

    /* ---------------- writeout defers (copyout.c) ---------------- */

    fn count_defered_outs(&self, h: &FileHdr) -> usize {
        self.deferouts
            .iter()
            .filter(|d| {
                d.header.ino == h.ino
                    && d.header.dev_maj == h.dev_maj
                    && d.header.dev_min == h.dev_min
            })
            .count()
    }

    fn last_link(&self, h: &FileHdr) -> bool {
        h.nlink == self.count_defered_outs(h) as u64 + 1
    }

    fn add_link_defer(&mut self, h: &FileHdr) {
        self.deferouts.push(Deferment::new(h));
    }

    fn writeout_other_defers(&mut self, h: &FileHdr, fd: i32) {
        // C's deferouts is a prepend list: head = most recently
        // deferred. Walk newest-first.
        let mut i = self.deferouts.len();
        while i > 0 {
            i -= 1;
            let d = &self.deferouts[i];
            if d.header.ino == h.ino
                && d.header.dev_maj == h.dev_maj
                && d.header.dev_min == h.dev_min
            {
                let mut dh = self.deferouts.remove(i).header;
                dh.filesize = 0;
                self.write_out_header(&mut dh, fd);
            }
        }
    }

    fn writeout_defered_file(&mut self, header: &FileHdr, fd: i32) {
        let mut file_hdr = header.clone();
        let p = Path::new(OsStr::from_bytes(&header.name));
        let in_file = match OpenOptions::new().read(true).open(p) {
            Ok(f) => f,
            Err(_) => {
                open_error(&header.name);
                return;
            }
        };
        let in_fd = std::os::unix::io::AsRawFd::as_raw_fd(&in_file);
        if self.opts.archive_format == Fmt::CrcAscii {
            file_hdr.chksum =
                self.read_for_checksum(in_fd, file_hdr.filesize.max(0) as u64, &header.name);
        }
        if self.write_out_header(&mut file_hdr, fd) {
            return;
        }
        self.copy_disk_to_tape(in_fd, fd, file_hdr.filesize.max(0) as u64, &header.name);
        self.warn_if_file_changed(
            &header.name,
            file_hdr.filesize.max(0) as u64,
            file_hdr.mtime,
        );
        if self.opts.archive_format == Fmt::Tar || self.opts.archive_format == Fmt::Ustar {
            self.add_inode(
                file_hdr.ino,
                &file_hdr.name.clone(),
                file_hdr.dev_maj,
                file_hdr.dev_min,
            );
        }
        self.tape_pad_output(fd, file_hdr.filesize.max(0) as u64);
        if self.opts.reset_time_flag {
            self.set_file_times(in_fd, &header.name, file_hdr.mtime, file_hdr.mtime, false);
        }
    }

    fn writeout_final_defers(&mut self, fd: i32) {
        while let Some(d) = self.deferouts.pop() {
            let header = d.header.clone();
            // C counts list members matching d's inode *including* d;
            // other_count == 1 there means d is the only remaining link.
            // Since we popped d first, the equivalent is 0 remaining.
            let other_count = self.count_defered_outs(&header);
            if other_count == 0 {
                self.writeout_defered_file(&header, fd);
            } else {
                let mut fh = header.clone();
                fh.filesize = 0;
                self.write_out_header(&mut fh, fd);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* process_copy_in                                                     */
/* ------------------------------------------------------------------ */

impl Engine {
    fn read_pattern_file(&mut self) {
        let name = match &self.opts.pattern_file {
            Some(n) => n.clone(),
            None => return,
        };
        let p = Path::new(OsStr::from_bytes(&name));
        let mut f = match File::open(p) {
            Ok(f) => f,
            Err(e) => {
                // open_fatal: "cpio: NAME: Cannot open: ERR"
                let mut m = quotearg(&name, true);
                m.extend_from_slice(b": Cannot open: ");
                let e2 = e.raw_os_error().unwrap_or(0);
                m.extend_from_slice(ffi::strerror(e2).as_bytes());
                fatal(&m);
            }
        };
        let mut lines = Vec::new();
        while let Some(l) = Self::ds_fgetstr_file(&mut f, b'\n') {
            lines.push(l);
        }
        // cmdline patterns first, then file patterns
        let mut pats = self.opts.patterns.clone();
        pats.extend(lines);
        self.opts.patterns = pats;
    }

    fn query_rename(&mut self, h: &mut FileHdr) -> bool {
        // returns true to skip this file
        if self.opts.rename_flag {
            if let Some(t) = &mut self.tty_out {
                let mut m = b"rename ".to_vec();
                m.extend_from_slice(&h.name);
                m.extend_from_slice(b" -> ");
                let _ = t.write_all(&m);
                let _ = t.flush();
            }
            // ds_fgets on tty_in
            let mut line = Vec::new();
            if let Some(t) = &mut self.tty_in {
                let mut b = [0u8; 1];
                loop {
                    match t.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if b[0] == b'\n' {
                                break;
                            }
                            line.push(b[0]);
                        }
                    }
                }
            }
            if line.is_empty() {
                return true;
            }
            h.set_name(&line);
            false
        } else if self.opts.rename_batch_file.is_some() {
            if self.rename_in.is_none() {
                return true;
            }
            let f = self.rename_in.as_mut().unwrap();
            match Self::ds_fgetstr_file(f, b'\n') {
                Some(l) if !l.is_empty() => {
                    h.set_name(&l);
                    false
                }
                _ => true,
            }
        } else {
            false
        }
    }

    fn process_copy_in(&mut self) {
        self.newdir_umask = ffi::umask(0);

        self.read_pattern_file();

        if let Some(rb) = self.opts.rename_batch_file.clone() {
            let p = Path::new(OsStr::from_bytes(&rb));
            match File::open(p) {
                Ok(f) => self.rename_in = Some(f),
                Err(e) => {
                    // C quirk: reports TTY_NAME even for the batch file.
                    let mut full = prog();
                    full.extend_from_slice(b": /dev/tty: ");
                    full.extend_from_slice(ffi::strerror(e.raw_os_error().unwrap_or(0)).as_bytes());
                    full.push(b'\n');
                    stderr_write(&full);
                    std::process::exit(2);
                }
            }
        } else if self.opts.rename_flag {
            match File::open("/dev/tty") {
                Ok(f) => self.tty_in = Some(f),
                Err(e) => {
                    let mut full = prog();
                    full.extend_from_slice(b": /dev/tty: ");
                    full.extend_from_slice(ffi::strerror(e.raw_os_error().unwrap_or(0)).as_bytes());
                    full.push(b'\n');
                    stderr_write(&full);
                    std::process::exit(2);
                }
            }
            match OpenOptions::new().write(true).open("/dev/tty") {
                Ok(f) => self.tty_out = Some(f),
                Err(e) => {
                    let mut full = prog();
                    full.extend_from_slice(b": /dev/tty: ");
                    full.extend_from_slice(ffi::strerror(e.raw_os_error().unwrap_or(0)).as_bytes());
                    full.push(b'\n');
                    stderr_write(&full);
                    std::process::exit(2);
                }
            }
        }

        if self.opts.table_flag && self.opts.verbose_flag {
            self.current_timespec();
        }

        // Check whether the input file might be a tape (fstat; blk/chr).
        let fd_in = self.archive_des;
        match ffi::fd_mode(fd_in) {
            Ok(mode) => {
                let fmt = (mode & 0o170000) as u32;
                self.input_is_special = fmt == 0o060000 || fmt == 0o020000;
            }
            Err(e) => fatal_errno(b"standard input is closed", e),
        }

        self.change_dir();

        loop {
            self.swapping_hw = false;
            self.swapping_b = false;
            if self.opts.append_flag {
                self.last_header_start = (self.input_bytes - self.input_size as u64) as i64;
            }
            let mut h = FileHdr::new();
            self.read_in_header(&mut h, fd_in);

            let mut skip_file;
            if h.namesize == 0 {
                skip_file = true;
            } else if h.name.as_slice() == TRAILER {
                break;
            } else {
                safer_name_suffix(&mut h.name, false, !self.opts.no_abs_paths_flag, false);
                h.namesize = h.name.len() + 1;
                if self.opts.patterns.is_empty() {
                    skip_file = false;
                } else {
                    skip_file = self.opts.copy_matching_files;
                    for pat in self.opts.patterns.clone() {
                        if skip_file != self.opts.copy_matching_files {
                            break;
                        }
                        if fnmatch(&pat, &h.name) {
                            skip_file = !self.opts.copy_matching_files;
                        }
                    }
                }
            }

            if skip_file {
                if h.nlink > 1
                    && (self.opts.archive_format == Fmt::NewAscii
                        || self.opts.archive_format == Fmt::CrcAscii)
                {
                    if self.create_defered_links_to_skipped(&mut h, fd_in) < 0 {
                        self.tape_toss(fd_in, h.filesize.max(0) as u64);
                        self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
                    }
                } else {
                    self.tape_toss(fd_in, h.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
                }
            } else if self.opts.table_flag {
                self.list_file(&mut h, fd_in);
            } else if self.opts.append_flag {
                self.tape_toss(fd_in, h.filesize.max(0) as u64);
                self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
            } else if self.opts.only_verify_crc_flag {
                if h.mode & CP_IFMT == CP_IFLNK
                    && self.opts.archive_format != Fmt::Tar
                    && self.opts.archive_format != Fmt::Ustar
                {
                    self.tape_toss(fd_in, h.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
                    continue;
                }
                self.crc = 0;
                self.tape_toss(fd_in, h.filesize.max(0) as u64);
                self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
                if self.crc_i_flag && self.crc != h.chksum {
                    let mut m = h.name.clone();
                    m.extend_from_slice(b": checksum error (0x");
                    m.extend_from_slice(format!("{:x}", self.crc).as_bytes());
                    m.extend_from_slice(b", should be 0x");
                    m.extend_from_slice(format!("{:x}", h.chksum).as_bytes());
                    m.push(b')');
                    error_msg(&m);
                }
                if self.opts.verbose_flag {
                    let mut o = h.name.clone();
                    o.push(b'\n');
                    stderr_write(&o);
                }
                if self.opts.dot_flag {
                    stderr_write(b".");
                }
            } else {
                if (self.opts.rename_flag || self.opts.rename_batch_file.is_some())
                    && self.query_rename(&mut h)
                {
                    self.tape_toss(fd_in, h.filesize.max(0) as u64);
                    self.tape_skip_padding_in(fd_in, h.filesize.max(0) as u64);
                    continue;
                }
                self.copyin_file(&mut h, fd_in);
                if self.opts.verbose_flag {
                    let mut o = h.name.clone();
                    o.push(b'\n');
                    stderr_write(&o);
                }
                if self.opts.dot_flag {
                    stderr_write(b".");
                }
            }
        }

        if self.opts.dot_flag {
            stderr_write(b"\n");
        }
        self.replace_symlink_placeholders();
        self.apply_delayed_set_stat();
        if self.opts.append_flag {
            return;
        }
        if self.opts.archive_format == Fmt::NewAscii || self.opts.archive_format == Fmt::CrcAscii {
            self.create_final_defers();
        }
        if !self.opts.quiet_flag {
            let blocks = (self.input_bytes + self.io_block() as u64 - 1) / self.io_block() as u64;
            let mut m = blocks.to_string().into_bytes();
            m.extend_from_slice(if blocks == 1 {
                b" block\n"
            } else {
                b" blocks\n"
            });
            stderr_write(&m);
        }
    }
}

/* ------------------------------------------------------------------ */
/* process_copy_out                                                    */
/* ------------------------------------------------------------------ */

impl Engine {
    fn process_copy_out(&mut self) {
        let out_fd = self.archive_des;

        // Check whether the output file might be a tape (fstat; blk/chr).
        match ffi::fd_mode(out_fd) {
            Ok(mode) => {
                let fmt = (mode & 0o170000) as u32;
                self.output_is_special = fmt == 0o060000 || fmt == 0o020000;
            }
            Err(e) => fatal_errno(b"standard output is closed", e),
        }

        if self.opts.append_flag {
            // C calls process_copy_in then prepare_append.
            // archive_des is already the O_RDWR archive fd.
            self.process_copy_in();
            self.prepare_append(out_fd);
        } else {
            self.change_dir();
        }

        while let Some(input_name) = self.ds_fgetstr_stdin(self.opts.name_end) {
            if input_name.is_empty() {
                error_msg(b"blank line ignored");
                continue;
            }
            let p = Path::new(OsStr::from_bytes(&input_name));
            let st = match self.xstat(p) {
                Ok(s) => s,
                Err(e) => {
                    ffi::set_errno_override(e.raw_os_error().unwrap_or(0));
                    stat_error(&input_name);
                    continue;
                }
            };
            let mut h = FileHdr::new();
            stat_to_cpio(&mut h, &st, &self.opts.clone(), self);

            let mut name_for_header = input_name.clone();
            if (self.opts.archive_format == Fmt::Tar || self.opts.archive_format == Fmt::Ustar)
                && st.is_dir
                && !name_for_header.ends_with(b"/")
            {
                // ensure trailing '/'
                name_for_header.push(b'/');
            }
            let orig_name = name_for_header.clone();
            safer_name_suffix(
                &mut name_for_header,
                false,
                !self.opts.no_abs_paths_flag,
                true,
            );
            h.set_name(&name_for_header);

            match h.mode & CP_IFMT {
                CP_IFREG => {
                    if self.opts.archive_format == Fmt::Tar
                        || self.opts.archive_format == Fmt::Ustar
                    {
                        if let Some(other) = self
                            .find_inode_file(h.ino, h.dev_maj, h.dev_min)
                            .map(|v| v.to_vec())
                        {
                            h.tar_linkname = Some(other);
                            if self.write_out_header(&mut h, out_fd) {
                                continue;
                            }
                            // fallthrough to verbose/dot below via 'break'
                            self.post_file_out(&orig_name);
                            continue;
                        }
                    }
                    if (self.opts.archive_format == Fmt::NewAscii
                        || self.opts.archive_format == Fmt::CrcAscii)
                        && h.nlink > 1
                    {
                        if self.last_link(&h) {
                            self.writeout_other_defers(&h, out_fd);
                        } else {
                            self.add_link_defer(&h);
                            self.post_file_out(&orig_name);
                            continue;
                        }
                    }
                    // open + copy
                    let op = Path::new(OsStr::from_bytes(&orig_name));
                    let inf = match OpenOptions::new().read(true).open(op) {
                        Ok(f) => f,
                        Err(_) => {
                            open_error(&orig_name);
                            self.post_file_out(&orig_name);
                            continue;
                        }
                    };
                    let in_fd = std::os::unix::io::AsRawFd::as_raw_fd(&inf);
                    if self.opts.archive_format == Fmt::CrcAscii {
                        h.chksum =
                            self.read_for_checksum(in_fd, h.filesize.max(0) as u64, &orig_name);
                    }
                    if self.write_out_header(&mut h, out_fd) {
                        continue;
                    }
                    self.copy_disk_to_tape(in_fd, out_fd, h.filesize.max(0) as u64, &orig_name);
                    self.warn_if_file_changed(&orig_name, h.filesize.max(0) as u64, h.mtime);
                    if self.opts.archive_format == Fmt::Tar
                        || self.opts.archive_format == Fmt::Ustar
                    {
                        self.add_inode(h.ino, &orig_name.clone(), h.dev_maj, h.dev_min);
                    }
                    self.tape_pad_output(out_fd, h.filesize.max(0) as u64);
                    if self.opts.reset_time_flag {
                        self.set_file_times(in_fd, &orig_name, st.atime, st.mtime, false);
                    }
                }
                CP_IFDIR => {
                    h.filesize = 0;
                    if self.opts.ignore_dirnlink_option {
                        h.nlink = 2;
                    }
                    if self.write_out_header(&mut h, out_fd) {
                        continue;
                    }
                }
                CP_IFCHR | CP_IFBLK | CP_IFSOCK | CP_IFIFO => {
                    if self.opts.archive_format == Fmt::Tar {
                        let mut m = orig_name.clone();
                        m.extend_from_slice(b" not dumped: not a regular file");
                        error_msg(&m);
                        continue;
                    } else if self.opts.archive_format == Fmt::Ustar {
                        if let Some(other) = self
                            .find_inode_file(h.ino, h.dev_maj, h.dev_min)
                            .map(|v| v.to_vec())
                        {
                            h.mode = st.mode & 0o7777;
                            h.mode |= CP_IFREG;
                            h.tar_linkname = Some(other);
                            if self.write_out_header(&mut h, out_fd) {
                                continue;
                            }
                            self.post_file_out(&orig_name);
                            continue;
                        }
                        self.add_inode(h.ino, &orig_name.clone(), h.dev_maj, h.dev_min);
                    }
                    h.filesize = 0;
                    if self.write_out_header(&mut h, out_fd) {
                        continue;
                    }
                }
                CP_IFLNK => {
                    let target = match fs::read_link(Path::new(OsStr::from_bytes(&orig_name))) {
                        Ok(t) => t,
                        Err(_) => {
                            readlink_warn(&orig_name);
                            continue;
                        }
                    };
                    let mut link_bytes: Vec<u8> = target.as_os_str().as_bytes().to_vec();
                    safer_name_suffix(&mut link_bytes, false, !self.opts.no_abs_paths_flag, true);
                    h.filesize = link_bytes.len() as i64;
                    if self.opts.archive_format == Fmt::Tar
                        || self.opts.archive_format == Fmt::Ustar
                    {
                        if link_bytes.len() + 1 > TARLINKNAMESIZE {
                            let mut m = h.name.clone();
                            m.extend_from_slice(b": symbolic link too long");
                            error_msg(&m);
                        } else {
                            h.tar_linkname = Some(link_bytes.clone());
                            if self.write_out_header(&mut h, out_fd) {
                                continue;
                            }
                        }
                    } else {
                        if self.write_out_header(&mut h, out_fd) {
                            continue;
                        }
                        self.tape_write(out_fd, &link_bytes);
                        self.tape_pad_output(out_fd, link_bytes.len() as u64);
                    }
                }
                _ => {
                    let mut m = orig_name.clone();
                    m.extend_from_slice(b": unknown file type");
                    error_msg(&m);
                }
            }
            self.post_file_out(&orig_name);
        }

        self.writeout_final_defers(out_fd);
        // trailer
        let mut h = FileHdr::new();
        h.nlink = 1;
        h.set_name(TRAILER);
        if self.opts.archive_format != Fmt::Tar && self.opts.archive_format != Fmt::Ustar {
            self.write_out_header(&mut h, out_fd);
        } else {
            self.write_nuls(out_fd, 1024, true);
        }
        self.tape_clear_rest_of_block(out_fd);
        self.tape_empty_output(out_fd);
        if self.opts.dot_flag {
            stderr_write(b"\n");
        }
        if !self.opts.quiet_flag {
            let blocks = (self.output_bytes + self.io_block() as u64 - 1) / self.io_block() as u64;
            let mut m = blocks.to_string().into_bytes();
            m.extend_from_slice(if blocks == 1 {
                b" block\n"
            } else {
                b" blocks\n"
            });
            stderr_write(&m);
        }
    }

    fn post_file_out(&mut self, orig_name: &[u8]) {
        if self.opts.verbose_flag {
            let mut o = quote(orig_name);
            o.push(b'\n');
            stderr_write(&o);
        }
        if self.opts.dot_flag {
            stderr_write(b".");
        }
    }
}

/* ------------------------------------------------------------------ */
/* process_copy_pass                                                   */
/* ------------------------------------------------------------------ */

impl Engine {
    fn process_copy_pass(&mut self) {
        self.newdir_umask = ffi::umask(0);

        // output_name prefix = directory_name (+ '/' ), or cwd-joined
        // when -D relative. C builds: [pwd + '/'] + directory_name + '/'
        let mut out_prefix: Vec<u8> = Vec::new();
        if self.opts.change_directory.is_some() && !self.opts.directory_name.starts_with(b"/") {
            if let Ok(cwd) = std::env::current_dir() {
                out_prefix.extend_from_slice(cwd.as_os_str().as_bytes());
                out_prefix.push(b'/');
            }
        }
        out_prefix.extend_from_slice(&self.opts.directory_name);
        out_prefix.push(b'/');
        let dirname_len = out_prefix.len();

        self.change_dir();

        while let Some(input_name) = self.ds_fgetstr_stdin(self.opts.name_end) {
            if input_name.is_empty() {
                error_msg(b"blank line ignored");
                continue;
            }
            // skip "." and "./"
            if input_name == b"." || input_name == b"./" {
                continue;
            }
            let ip = Path::new(OsStr::from_bytes(&input_name));
            let st = match self.xstat(ip) {
                Ok(s) => s,
                Err(e) => {
                    ffi::set_errno_override(e.raw_os_error().unwrap_or(0));
                    stat_error(&input_name);
                    continue;
                }
            };

            // strip leading '/'s for output name
            let mut slash = 0usize;
            while slash < input_name.len() && input_name[slash] == b'/' {
                slash += 1;
            }
            let mut out_name = out_prefix.clone();
            out_name.truncate(dirname_len);
            out_name.extend_from_slice(&input_name[slash..]);

            let mut existing_dir = false;
            let op = Path::new(OsStr::from_bytes(&out_name));
            if let Ok(ost) = fs::symlink_metadata(op) {
                let om = meta_to_stat(&ost);
                if om.is_dir && st.is_dir {
                    existing_dir = true;
                } else if !self.opts.unconditional_flag && st.mtime <= om.mtime {
                    let mut m = out_name.clone();
                    m.extend_from_slice(b" not created: newer or same age version exists");
                    error_msg(&m);
                    continue;
                } else {
                    let res = if om.is_dir {
                        fs::remove_dir(op)
                    } else {
                        fs::remove_file(op)
                    };
                    if res.is_err() {
                        let mut m = b"cannot remove current ".to_vec();
                        m.extend_from_slice(&out_name);
                        let e = ffi::errno();
                        let mut full = prog();
                        full.extend_from_slice(b": ");
                        full.extend_from_slice(&m);
                        full.push(b':');
                        full.push(b' ');
                        full.extend_from_slice(ffi::strerror(e).as_bytes());
                        full.push(b'\n');
                        stderr_write(&full);
                        continue;
                    }
                }
            }

            if st.is_reg {
                let mut link_res = -1i32;
                if self.opts.link_flag {
                    link_res = self.link_to_name(&out_name, &input_name);
                }
                if link_res < 0 && st.nlink > 1 {
                    link_res = self.link_to_maj_min_ino(
                        &out_name,
                        gnu_dev_major(st.dev),
                        gnu_dev_minor(st.dev),
                        st.ino,
                    );
                }
                if link_res < 0 {
                    let inf = match OpenOptions::new().read(true).open(ip) {
                        Ok(f) => f,
                        Err(_) => {
                            open_error(&input_name);
                            self.post_file_out(&out_name);
                            continue;
                        }
                    };
                    let in_fd = std::os::unix::io::AsRawFd::as_raw_fd(&inf);
                    let mut outf = OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(op);
                    if outf.is_err() && self.opts.create_dir_flag {
                        self.create_all_directories(&out_name);
                        outf = OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .mode(0o600)
                            .open(op);
                    }
                    let out_file = match outf {
                        Ok(f) => f,
                        Err(_) => {
                            open_error(&out_name);
                            self.post_file_out(&out_name);
                            continue;
                        }
                    };
                    let out_fd = std::os::unix::io::AsRawFd::as_raw_fd(&out_file);
                    self.copy_disk_to_disk(in_fd, out_fd, st.size.max(0) as u64, &input_name);
                    self.disk_empty_output(out_fd, true);
                    // set_copypass_perms
                    let mut fh = FileHdr::new();
                    stat_to_cpio(&mut fh, &st, &self.opts.clone(), self);
                    fh.name = out_name.clone();
                    self.set_perms(out_fd, &fh);
                    if self.opts.reset_time_flag {
                        self.set_file_times(in_fd, &input_name, st.atime, st.mtime, false);
                        self.set_file_times(out_fd, &out_name, st.atime, st.mtime, false);
                    }
                    self.warn_if_file_changed(&input_name, st.size.max(0) as u64, st.mtime);
                }
            } else if st.is_dir {
                let mut fh = FileHdr::new();
                stat_to_cpio(&mut fh, &st, &self.opts.clone(), self);
                fh.name = out_name.clone();
                fh.namesize = out_name.len() + 1;
                self.cpio_create_dir(&fh, existing_dir);
            } else if st.is_chr || st.is_blk || st.is_fifo || st.is_sock {
                let mut link_res = -1i32;
                if self.opts.link_flag {
                    link_res = self.link_to_name(&out_name, &input_name);
                }
                if link_res < 0 && st.nlink > 1 {
                    link_res = self.link_to_maj_min_ino(
                        &out_name,
                        gnu_dev_major(st.dev),
                        gnu_dev_minor(st.dev),
                        st.ino,
                    );
                }
                if link_res < 0 {
                    // mknod with full mode incl IFMT + rdev
                    let full_mode = st.mode_full();
                    let res = ffi::mknod(&out_name, full_mode, st.rdev);
                    let res = if res < 0 && self.opts.create_dir_flag {
                        self.create_all_directories(&out_name);
                        ffi::mknod(&out_name, full_mode, st.rdev)
                    } else {
                        res
                    };
                    if res < 0 {
                        mknod_error(&out_name);
                        self.post_file_out(&out_name);
                        continue;
                    }
                    let mut fh = FileHdr::new();
                    stat_to_cpio(&mut fh, &st, &self.opts.clone(), self);
                    fh.name = out_name.clone();
                    self.set_perms(-1, &fh);
                }
            } else if st.is_lnk {
                let target = match fs::read_link(ip) {
                    Ok(t) => t,
                    Err(_) => {
                        readlink_error(&input_name);
                        self.post_file_out(&out_name);
                        continue;
                    }
                };
                let link_bytes = target.as_os_str().as_bytes();
                let mut res = std::os::unix::fs::symlink(OsStr::from_bytes(link_bytes), op)
                    .map(|_| 0)
                    .unwrap_or_else(|e| -(e.raw_os_error().unwrap_or(1)));
                if res < 0 && self.opts.create_dir_flag {
                    self.create_all_directories(&out_name);
                    res = std::os::unix::fs::symlink(OsStr::from_bytes(link_bytes), op)
                        .map(|_| 0)
                        .unwrap_or_else(|e| -(e.raw_os_error().unwrap_or(1)));
                }
                if res < 0 {
                    symlink_error(&out_name, link_bytes);
                    self.post_file_out(&out_name);
                    continue;
                }
                if !self.opts.no_chown_flag {
                    let uid = if self.opts.set_owner_flag {
                        self.opts.set_owner
                    } else {
                        st.uid
                    };
                    let gid = if self.opts.set_group_flag {
                        self.opts.set_group
                    } else {
                        st.gid
                    };
                    if ffi::lchown(&out_name, uid as i64, gid as i64) < 0 && ffi::errno() != 1 {
                        chown_error_details(&out_name, uid, gid);
                    }
                }
                if self.opts.retain_time_flag {
                    self.set_file_times(-1, &out_name, st.atime, st.mtime, true);
                }
            } else {
                let mut m = input_name.clone();
                m.extend_from_slice(b": unknown file type");
                error_msg(&m);
            }

            self.post_file_out(&out_name);
        }

        if self.opts.dot_flag {
            stderr_write(b"\n");
        }
        self.apply_delayed_set_stat();
        if !self.opts.quiet_flag {
            let blocks = (self.output_bytes + self.io_block() as u64 - 1) / self.io_block() as u64;
            let mut m = blocks.to_string().into_bytes();
            m.extend_from_slice(if blocks == 1 {
                b" block\n"
            } else {
                b" blocks\n"
            });
            stderr_write(&m);
        }
    }
}
