//! Integration tests for SigmaOS-cpio (AAA pattern).
//!
//! CLI tests drive the built `cpio` binary; unit tests cover the
//! public helpers ported from the reference implementation.

use sigmaos_cpio_lib::{fnmatch, mode_string, quotearg, safer_name_suffix};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn cpio() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cpio"));
    c.env("TZ", "UTC");
    c
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sigmaos-cpio-test-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(p: &Path, data: &[u8]) {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, data).unwrap();
}

/* ------------------------------------------------------------------ */
/* fnmatch                                                             */
/* ------------------------------------------------------------------ */

#[test]
fn fnmatch_star_matches_everything() {
    // Arrange
    let pat = b"*";
    // Act & Assert
    assert!(fnmatch(pat, b"anything"));
    assert!(fnmatch(pat, b""));
    assert!(fnmatch(pat, b"a/b/c"));
}

#[test]
fn fnmatch_question_and_class() {
    // Arrange
    // Act & Assert
    assert!(fnmatch(b"a?c", b"abc"));
    assert!(!fnmatch(b"a?c", b"ac"));
    assert!(fnmatch(b"[ab]x", b"ax"));
    assert!(fnmatch(b"[ab]x", b"bx"));
    assert!(!fnmatch(b"[ab]x", b"cx"));
    assert!(fnmatch(b"file[0-9]", b"file7"));
    assert!(!fnmatch(b"file[0-9]", b"filex"));
}

#[test]
fn fnmatch_literal_and_prefix() {
    // Arrange
    // Act & Assert
    assert!(fnmatch(b"exact", b"exact"));
    assert!(!fnmatch(b"exact", b"exactly"));
    assert!(!fnmatch(b"exact", b"exac"));
    assert!(fnmatch(b"sub/*", b"sub/b.txt"));
}

/* ------------------------------------------------------------------ */
/* safer_name_suffix                                                   */
/* ------------------------------------------------------------------ */

#[test]
fn safer_name_suffix_strips_dotdot_and_slashes() {
    // Arrange
    let mut n = b"../etc/passwd".to_vec();
    // Act
    safer_name_suffix(&mut n, false, false, false);
    // Assert
    assert_eq!(n, b"etc/passwd");
}

#[test]
fn safer_name_suffix_absolute_names_keeps_leading_slash() {
    // Arrange
    let mut n = b"/abs/path".to_vec();
    // Act
    safer_name_suffix(&mut n, false, true, false);
    // Assert
    assert_eq!(n, b"/abs/path");
}

#[test]
fn safer_name_suffix_empty_becomes_dot() {
    // Arrange
    let mut n = Vec::new();
    // Act
    safer_name_suffix(&mut n, false, false, false);
    // Assert
    assert_eq!(n, b".");
}

#[test]
fn safer_name_suffix_strips_leading_dots_when_requested() {
    // Arrange
    let mut n = b"./foo".to_vec();
    // Act
    safer_name_suffix(&mut n, false, false, true);
    // Assert
    assert_eq!(n, b"foo");
}

/* ------------------------------------------------------------------ */
/* mode_string / quotearg                                               */
/* ------------------------------------------------------------------ */

#[test]
fn mode_string_regular_file() {
    // Arrange: S_IFREG | 0644
    // Act
    let s = mode_string(0o100644);
    // Assert
    assert_eq!(s, b"-rw-r--r--");
}

#[test]
fn mode_string_directory_and_symlink() {
    // Act & Assert
    assert_eq!(mode_string(0o040755), b"drwxr-xr-x");
    assert_eq!(mode_string(0o120777), b"lrwxrwxrwx");
}

#[test]
fn mode_string_special_bits() {
    // Arrange: setuid + sticky
    // Act
    let s = mode_string(0o104755 | 0o4000 | 0o1000);
    // Assert
    assert_eq!(s, b"-rwsr-xr-t");
}

#[test]
fn quotearg_escapes_control_bytes() {
    // Arrange
    let name = b"bad\x07name";
    // Act
    let q = quotearg(name, false);
    // Assert: bell escapes as \a, printable bytes kept
    assert_eq!(q, b"bad\\aname");
    // extra_colon escapes ':' as "\:"
    assert_eq!(quotearg(b"a:b", true), b"a\\:b");
    assert_eq!(quotearg(b"a:b", false), b"a:b");
}

/* ------------------------------------------------------------------ */
/* CLI round-trip                                                      */
/* ------------------------------------------------------------------ */

#[test]
fn create_and_extract_roundtrip_newc() {
    // Arrange
    let dir = tmpdir("roundtrip");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    write(&src.join("a.txt"), b"hello\n");
    write(&src.join("sub/b.bin"), &[0u8, 1, 2, 255, 254]);
    std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();

    let arch = dir.join("a.cpio");

    // Act: create archive (names relative to src via -D)
    let st = cpio()
        .args(["-o", "-H", "newc", "-O"])
        .arg(&arch)
        .args(["-D", src.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin
                .take()
                .unwrap()
                .write_all(b"a.txt\nsub\nsub/b.bin\nlink\n")?;
            c.wait()
        })
        .unwrap();
    assert!(st.success());

    // Act: extract
    let st = cpio()
        .args(["-i", "-F"])
        .arg(&arch)
        .args(["-D", dst.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());

    // Assert
    assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"hello\n");
    assert_eq!(
        fs::read(dst.join("sub/b.bin")).unwrap(),
        vec![0u8, 1, 2, 255, 254]
    );
    assert_eq!(
        fs::read_link(dst.join("link")).unwrap(),
        PathBuf::from("a.txt")
    );
}

#[test]
fn list_table_output() {
    // Arrange
    let dir = tmpdir("list");
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    write(&src.join("one.txt"), b"1");
    write(&src.join("two.txt"), b"22");
    let arch = dir.join("a.cpio");

    let st = cpio()
        .args(["-o", "-H", "newc", "-O"])
        .arg(&arch)
        .args(["-D", src.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(b"one.txt\ntwo.txt\n")?;
            c.wait()
        })
        .unwrap();
    assert!(st.success());

    // Act
    let out = cpio().args(["-t", "-F"]).arg(&arch).output().unwrap();

    // Assert: names on stdout in order; block count on stderr
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines, vec!["one.txt", "two.txt"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("block"));
}

#[test]
fn extract_missing_archive_fails() {
    // Arrange
    let dir = tmpdir("missing");
    let arch = dir.join("nope.cpio");

    // Act
    let out = cpio().args(["-t", "-F"]).arg(&arch).output().unwrap();

    // Assert
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Cannot open"));
}

#[test]
fn create_rejects_conflicting_modes() {
    // Arrange / Act: -o and -i together is a usage error
    let out = cpio().args(["-o", "-i"]).output().unwrap();
    // Assert
    assert!(!out.status.success());
}
