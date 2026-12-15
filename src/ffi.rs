//! Isolated libc FFI for SigmaOS-cpio.
//!
//! All `unsafe` code in this crate lives here: ownership changes, node
//! creation, timestamp setting, umask/euid queries, and passwd/group
//! lookups that have no safe std equivalent.

#![allow(unsafe_code)]

use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

extern "C" {
    #[link_name = "geteuid"]
    fn geteuid_raw() -> c_uint;
    #[link_name = "getuid"]
    fn getuid_raw() -> c_uint;
    #[link_name = "umask"]
    fn umask_raw(mask: c_uint) -> c_uint;
    #[link_name = "chown"]
    fn chown_raw(path: *const c_char, uid: c_uint, gid: c_uint) -> c_int;
    #[link_name = "lchown"]
    fn lchown_raw(path: *const c_char, uid: c_uint, gid: c_uint) -> c_int;
    #[link_name = "fchown"]
    fn fchown_raw(fd: c_int, uid: c_uint, gid: c_uint) -> c_int;
    #[link_name = "mknod"]
    fn mknod_raw(path: *const c_char, mode: c_uint, dev: c_ulong) -> c_int;
    #[link_name = "utimensat"]
    fn utimensat_raw(
        dirfd: c_int,
        path: *const c_char,
        times: *const Timespec,
        flags: c_int,
    ) -> c_int;
    #[link_name = "futimens"]
    fn futimens_raw(fd: c_int, times: *const Timespec) -> c_int;
    #[link_name = "strerror"]
    fn strerror_raw(errnum: c_int) -> *mut c_char;
    #[link_name = "__errno_location"]
    fn errno_location() -> *mut c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn lseek(fd: c_int, offset: i64, whence: c_int) -> i64;
    fn close(fd: c_int) -> c_int;
    #[link_name = "getpwuid"]
    fn getpwuid_raw(uid: c_uint) -> *mut Passwd;
    #[link_name = "getpwnam"]
    fn getpwnam_raw(name: *const c_char) -> *mut Passwd;
    #[link_name = "getgrgid"]
    fn getgrgid_raw(gid: c_uint) -> *mut Group;
    #[link_name = "getgrnam"]
    fn getgrnam_raw(name: *const c_char) -> *mut Group;
    #[link_name = "endpwent"]
    fn endpwent_raw();
    #[link_name = "endgrent"]
    fn endgrent_raw();
    #[link_name = "ctime_r"]
    fn ctime_r_raw(timep: *const i64, buf: *mut c_char) -> *mut c_char;
    #[link_name = "statx"]
    fn statx_raw(
        dirfd: c_int,
        path: *const c_char,
        flags: c_int,
        mask: c_uint,
        buf: *mut c_void,
    ) -> c_int;
}

#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
pub struct Passwd {
    pub pw_name: *mut c_char,
    pub pw_passwd: *mut c_char,
    pub pw_uid: c_uint,
    pub pw_gid: c_uint,
    pub pw_gecos: *mut c_char,
    pub pw_dir: *mut c_char,
    pub pw_shell: *mut c_char,
}

#[repr(C)]
pub struct Group {
    pub gr_name: *mut c_char,
    pub gr_passwd: *mut c_char,
    pub gr_gid: c_uint,
    pub gr_mem: *mut *mut c_char,
}

const AT_FDCWD: c_int = -100;
const AT_SYMLINK_NOFOLLOW: c_int = 0x100;

fn c_path(path: &[u8]) -> Vec<c_char> {
    let mut v: Vec<c_char> = path.iter().map(|&b| b as c_char).collect();
    v.push(0);
    v
}

fn cstr_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

pub fn geteuid() -> u32 {
    unsafe { geteuid_raw() }
}

pub fn getuid() -> u32 {
    unsafe { getuid_raw() }
}

/// Set the process umask and return the previous value.
pub fn umask(mask: u32) -> u32 {
    unsafe { umask_raw(mask) }
}

fn do_chown(
    f: unsafe extern "C" fn(*const c_char, c_uint, c_uint) -> c_int,
    path: &[u8],
    uid: i64,
    gid: i64,
) -> i32 {
    let p = c_path(path);
    unsafe { f(p.as_ptr(), uid as c_uint, gid as c_uint) }
}

pub fn chown(path: &[u8], uid: i64, gid: i64) -> i32 {
    do_chown(chown_raw, path, uid, gid)
}

pub fn lchown(path: &[u8], uid: i64, gid: i64) -> i32 {
    do_chown(lchown_raw, path, uid, gid)
}

fn do_fchown(fd: i32, uid: i64, gid: i64) -> i32 {
    unsafe { fchown_raw(fd, uid as c_uint, gid as c_uint) }
}

pub fn fchown_or_chown(fd: i32, path: &[u8], uid: i64, gid: i64) -> i32 {
    if fd >= 0 {
        do_fchown(fd, uid, gid)
    } else {
        chown(path, uid, gid)
    }
}

pub fn mknod(path: &[u8], mode: u32, dev: u64) -> i32 {
    let p = c_path(path);
    unsafe { mknod_raw(p.as_ptr(), mode, dev as c_ulong) }
}

static ERR_OVERRIDE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Record the OS error from a failed `std::io` call so the next
/// `errno()` reports it. Needed because Rust's statx probe clobbers
/// the real errno after `fs::*_metadata` failures.
pub fn set_errno_override(err: i32) {
    ERR_OVERRIDE.store(err, std::sync::atomic::Ordering::Relaxed);
}

pub fn errno() -> i32 {
    let v = ERR_OVERRIDE.swap(0, std::sync::atomic::Ordering::Relaxed);
    if v != 0 {
        return v;
    }
    // Read errno directly: io::Error::last_os_error() issues its own
    // failing statx probe and would clobber the value we need.
    unsafe { *errno_location() }
}

pub fn strerror(e: i32) -> String {
    unsafe {
        let p = strerror_raw(e);
        if p.is_null() {
            String::new()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

/// Set file times. `atime`/`mtime` are seconds; `nofollow` selects
/// AT_SYMLINK_NOFOLLOW semantics for path-based updates.
pub fn set_times(fd: i32, path: &[u8], atime: i64, mtime: i64, nofollow: bool) -> i32 {
    let ts = [
        Timespec {
            tv_sec: atime,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: mtime,
            tv_nsec: 0,
        },
    ];
    unsafe {
        if fd >= 0 {
            futimens_raw(fd, ts.as_ptr())
        } else {
            let p = c_path(path);
            utimensat_raw(
                AT_FDCWD,
                p.as_ptr(),
                ts.as_ptr(),
                if nofollow { AT_SYMLINK_NOFOLLOW } else { 0 },
            )
        }
    }
}

/// Look up a passwd entry by uid. Returns (name, uid, gid).
pub fn getpwuid(uid: u32) -> Option<(String, u32, u32)> {
    unsafe {
        let p = getpwuid_raw(uid);
        if p.is_null() {
            None
        } else {
            Some((cstr_to_string((*p).pw_name), (*p).pw_uid, (*p).pw_gid))
        }
    }
}

pub fn getpwnam(name: &[u8]) -> Option<(String, u32, u32)> {
    let mut v: Vec<c_char> = name.iter().map(|&b| b as c_char).collect();
    v.push(0);
    unsafe {
        let p = getpwnam_raw(v.as_ptr());
        if p.is_null() {
            None
        } else {
            Some((cstr_to_string((*p).pw_name), (*p).pw_uid, (*p).pw_gid))
        }
    }
}

/// Look up a group entry by gid. Returns (name, gid).
pub fn getgrgid(gid: u32) -> Option<(String, u32)> {
    unsafe {
        let p = getgrgid_raw(gid);
        if p.is_null() {
            None
        } else {
            Some((cstr_to_string((*p).gr_name), (*p).gr_gid))
        }
    }
}

pub fn getgrnam(name: &[u8]) -> Option<(String, u32)> {
    let mut v: Vec<c_char> = name.iter().map(|&b| b as c_char).collect();
    v.push(0);
    unsafe {
        let p = getgrnam_raw(v.as_ptr());
        if p.is_null() {
            None
        } else {
            Some((cstr_to_string((*p).gr_name), (*p).gr_gid))
        }
    }
}

pub fn end_passwd() {
    unsafe { endpwent_raw() }
}

pub fn end_group() {
    unsafe { endgrent_raw() }
}

pub fn path_bytes(p: &Path) -> Vec<u8> {
    p.as_os_str().as_bytes().to_vec()
}

/// Raw read on an fd; returns bytes read, 0 on EOF, -1 on error.
pub fn sys_read(fd: i32, buf: &mut [u8]) -> isize {
    unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) }
}

/// Raw write on an fd.
pub fn sys_write(fd: i32, buf: &[u8]) -> isize {
    unsafe { write(fd, buf.as_ptr() as *const c_void, buf.len()) }
}

/// lseek on an fd.
pub fn sys_lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    unsafe { lseek(fd, offset, whence) }
}

/// close an fd (use only for fds we own).
pub fn sys_close(fd: i32) -> i32 {
    unsafe { close(fd) }
}

/// statx(2) on an fd (AT_EMPTY_PATH); returns the stx_mode u16 or errno.
/// stx_mode sits at byte offset 28 of struct statx (fixed kernel ABI).
pub fn fd_mode(fd: i32) -> Result<u16, i32> {
    const AT_EMPTY_PATH: i32 = 0x1000;
    const STATX_BASIC_STATS: u32 = 0x7ff;
    let mut buf = [0u64; 32]; // sizeof(struct statx) == 256
    let r = unsafe {
        statx_raw(
            fd,
            std::ptr::null(),
            AT_EMPTY_PATH,
            STATX_BASIC_STATS,
            buf.as_mut_ptr() as *mut c_void,
        )
    };
    if r != 0 {
        return Err(errno());
    }
    let b = buf.as_ptr() as *const u8;
    Ok(u16::from_ne_bytes(unsafe { [*b.add(28), *b.add(29)] }))
}

/// ctime(3) into a caller buffer; returns the 26-byte "Www Mmm dd
/// hh:mm:ss yyyy\n" string in the process timezone, like C ctime().
pub fn ctime(t: i64) -> [u8; 26] {
    let mut buf = [0u8; 26];
    unsafe {
        let p = ctime_r_raw(&t, buf.as_mut_ptr() as *mut c_char);
        if p.is_null() {
            return [0u8; 26];
        }
        let mut out = [0u8; 26];
        let mut i = 0;
        while i < 26 && *buf.as_ptr().add(i) != 0 {
            out[i] = buf[i];
            i += 1;
        }
        out
    }
}
