//! SigmaOS-cpio — command-line interface.
//!
//! Faithful port of the cpio 2.15 argument processor: argp-style
//! IN_ORDER option scanning (option processing stops at the first
//! non-option operand), long-option prefix matching with ambiguity
//! diagnostics, clustered short options, and the full
//! copy-in/copy-out/copy-pass usage validation.

use sigmaos_cpio_lib::{Engine, Fmt, Mode, Opts};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

const VERSION: &str = "cpio from SigmaOS 0.1.0\n";

const USAGE: &str = "\
Usage: cpio [-ioptBcvVbfnrsSAl0aLdmu?] [-C NUMBER] [-D DIR] [-H FORMAT]
            [-R [USER][:.][GROUP]] [-W FLAG] [-F [[USER@]HOST:]FILE-NAME]
            [-M STRING] [-I [[USER@]HOST:]FILE-NAME] [-E FILE]
            [-O [[USER@]HOST:]FILE-NAME] [--extract] [--create]
            [--pass-through] [--list] [--block-size=BLOCK-SIZE]
            [--verbose] [--version] [--help] [--usage]
            [destination-directory]
\n\
GNU `cpio' copies files to and from archives.

Main operation mode:
  -o, --create         create the archive (run in copy-out mode)
  -i, --extract        extract files from an archive (run in copy-in mode)
  -p, --pass-through   run in copy-pass mode
  -t, --list           print a table of contents of the input
\n\
Operation modifiers valid in any mode:
  -D, --directory=DIR  change to directory DIR
  -B                  set the I/O block size to 5120 bytes
  --block-size=SIZE    set the I/O block size to SIZE * 512 bytes
  -c                  use the old portable (ASCII) archive format
  -C, --io-size=NUM    set the I/O block size to NUM bytes
  -V, --dot            print a \".\" for each file processed
  -v, --verbose        verbosely list the files processed
  -W, --warning=FLAG   control warning display
  -R, --owner=SPEC     set ownership of created files
  --force-local        archive file is local, even if its name contains colons
  --format=FORMAT      use given archive FORMAT
  --quiet              do not print the number of blocks copied
\n\
Operation modifiers valid in copy-in and copy-out modes:
  -F, --file=ARCHIVE   use ARCHIVE instead of standard input/output
  -M, --message=STR    print STR when end of volume reached
  --rsh-command=CMD    use CMD instead of rsh
  --absolute-filenames / --no-absolute-filenames
  -0, --null           NUL-terminated filename list
  -L, --dereference    dereference symbolic links
  -a, --reset-access-time  reset access times after reading
\n\
Operation modifiers valid only in copy-in mode:
  -f, --nonmatching    only copy files not matching patterns
  -n, --numeric-uid-gid  show numeric UID/GID in listings
  -E, --pattern-file=F read patterns from F
  --only-verify-crc    only verify CRCs, don't extract
  -r, --rename         interactively rename files
  --rename-batch-file=F  read rename pairs from F
  -b, --swap           swap both halfwords and bytes
  -s, --swap-bytes     swap bytes of each halfword
  -S, --swap-halfwords swap halfwords of each word
  --to-stdout          extract files to standard output
  -I, --input=ARCHIVE  archive filename instead of standard input
\n\
Operation modifiers valid only in copy-out mode:
  -A, --append         append to an existing archive
  -O, --output=ARCHIVE archive filename instead of standard output
  --renumber-inodes    renumber inodes
  --ignore-devno       don't store device numbers
  --ignore-dirnlink    ignore directory link counts
  --device-independent create device-independent archives
  --sparse            write sparse files
  --make-directories  create leading directories where needed (-d)
  -m, --preserve-modification-time  retain modification times
  --unconditional      replace all files unconditionally (-u)
  --link               link files instead of copying (-l)
  --no-preserve-owner  do not change ownership
\n\
Operation modifiers valid only in copy-pass mode:
  -l, --link           link files instead of copying them
\n\
This is the SigmaOS implementation of cpio(1). For the full manual
see cpio(1) on your system.
";

/// argv[0] verbatim, captured before parsing.
static ARG0: std::sync::RwLock<Vec<u8>> = std::sync::RwLock::new(Vec::new());
/// --program-name value, if given (takes effect at its argv position).
static PROG_NAME: std::sync::RwLock<Option<Vec<u8>>> = std::sync::RwLock::new(None);

fn a0() -> Vec<u8> {
    ARG0.read()
        .map(|a| {
            if a.is_empty() {
                b"cpio".to_vec()
            } else {
                a.clone()
            }
        })
        .unwrap_or_else(|_| b"cpio".to_vec())
}

fn basename(b: &[u8]) -> Vec<u8> {
    b.rsplit(|&c| c == b'/').next().unwrap_or(b).to_vec()
}

/// Name used in "Usage:" lines and argp-error Try-lines:
/// --program-name, else basename(argv[0]).
fn short_name() -> Vec<u8> {
    if let Ok(g) = PROG_NAME.read() {
        if let Some(n) = g.as_ref() {
            return n.clone();
        }
    }
    basename(&a0())
}

/// Name used as the "prog:" diagnostic prefix for USAGE_ERRORs and
/// runtime diagnostics: --program-name, else argv[0] verbatim.
fn diag_name() -> Vec<u8> {
    if let Ok(g) = PROG_NAME.read() {
        if let Some(n) = g.as_ref() {
            return n.clone();
        }
    }
    a0()
}

fn set_program_name_arg(v: &[u8]) {
    if let Ok(mut g) = PROG_NAME.write() {
        *g = Some(v.to_vec());
    }
    sigmaos_cpio_lib::set_program_name(v);
}

fn usage_error(msg: &[u8]) -> ! {
    usage_error_code(msg, 2)
}

/// argp parse-stage errors exit with EX_USAGE (64); process_args
/// USAGE_ERRORs exit with PAXEXIT_FAILURE (2).
fn argp_error(msg: &[u8]) -> ! {
    usage_error_code(msg, 64)
}

fn try_line(name: &[u8]) -> Vec<u8> {
    let mut m = b"Try '".to_vec();
    m.extend_from_slice(name);
    m.extend_from_slice(b" --help' or '");
    m.extend_from_slice(name);
    m.extend_from_slice(b" --usage' for more information.\n");
    m
}

fn usage_error_code(msg: &[u8], code: i32) -> ! {
    let m = if code == 64 {
        // argp errors: prefix is argv[0] verbatim; Try-name is the
        // short program name.
        let mut p = a0();
        p.extend_from_slice(b": ");
        p.extend_from_slice(msg);
        p.push(b'\n');
        p.extend_from_slice(&try_line(&short_name()));
        p
    } else {
        // USAGE_ERROR: prefix is --program-name or argv[0]; the
        // Try-line always uses argv[0] verbatim.
        let mut p = diag_name();
        p.extend_from_slice(b": ");
        p.extend_from_slice(msg);
        p.push(b'\n');
        p.extend_from_slice(&try_line(&a0()));
        p
    };
    use std::io::Write;
    let _ = std::io::stderr().write_all(&m);
    std::process::exit(code);
}

fn usage_error_str(msg: &str) -> ! {
    usage_error(msg.as_bytes())
}

/* ------------------------------------------------------------------ */
/* Option state (mirrors main.c globals)                               */
/* ------------------------------------------------------------------ */

struct Ctx {
    copy_function: Option<Mode>,
    archive_format: Fmt,
    io_block_size: usize,
    name_end: u8,
    copy_matching_files: bool,
    archive_name: Option<Vec<u8>>,
    input_archive_name: Option<Vec<u8>>,
    output_archive_name: Option<Vec<u8>>,
    change_directory: Option<Vec<u8>>,
    pattern_file: Option<Vec<u8>>,
    table_flag: bool,
    link_flag: bool,
    rename_flag: bool,
    rename_batch_file: Option<Vec<u8>>,
    unconditional_flag: bool,
    verbose_flag: bool,
    dot_flag: bool,
    retain_time_flag: bool,
    append_flag: bool,
    swap_bytes_flag: bool,
    swap_halfwords_flag: bool,
    sparse_flag: bool,
    quiet_flag: bool,
    only_verify_crc_flag: bool,
    no_abs_paths_flag: bool,
    set_owner_flag: bool,
    set_owner: u32,
    set_group_flag: bool,
    set_group: u32,
    no_chown_flag: bool,
    create_dir_flag: bool,
    numeric_uid: bool,
    reset_time_flag: bool,
    to_stdout_option: bool,
    xstat_is_stat: bool,
    renumber_inodes_option: bool,
    ignore_devno_option: bool,
    ignore_dirnlink_option: bool,
    warn_option: u32,
    new_media_message: Option<Vec<u8>>,
    new_media_message_with_number: Option<Vec<u8>>,
    new_media_message_after_number: Option<Vec<u8>>,
    rsh_command: Option<Vec<u8>>,
    force_local_option: bool,
}

impl Ctx {
    fn new() -> Ctx {
        Ctx {
            copy_function: None,
            archive_format: Fmt::Unknown,
            io_block_size: 512,
            name_end: b'\n',
            copy_matching_files: true,
            archive_name: None,
            input_archive_name: None,
            output_archive_name: None,
            change_directory: None,
            pattern_file: None,
            table_flag: false,
            link_flag: false,
            rename_flag: false,
            rename_batch_file: None,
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
            force_local_option: false,
        }
    }

    fn set_mode(&mut self, m: Mode) {
        if self.copy_function.is_some() {
            usage_error_str("Mode already defined");
        }
        self.copy_function = Some(m);
    }

    fn set_format(&mut self, f: Fmt) {
        if self.archive_format != Fmt::Unknown {
            usage_error_str("Archive format multiply defined");
        }
        self.archive_format = f;
    }

    fn atoi_bytes(s: &[u8]) -> i64 {
        // C atoi: skip isspace, optional sign, decimal digits.
        let mut i = 0;
        while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        }
        let mut neg = false;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            neg = s[i] == b'-';
            i += 1;
        }
        let mut v: i64 = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((s[i] - b'0') as i64);
            i += 1;
        }
        if neg {
            -v
        } else {
            v
        }
    }

    fn opt_block_size(&mut self, arg: &[u8]) {
        // --block-size: N*512 with range check against INT_MAX.
        let n = Self::atoi_bytes(arg);
        if n < 1 || n > (i32::MAX as i64) / 512 {
            usage_error_str("invalid block size");
        }
        self.io_block_size = (n * 512) as usize;
    }

    fn opt_io_size(&mut self, arg: &[u8]) {
        // -C/--io-size: raw byte count, only lower bound checked.
        let n = Self::atoi_bytes(arg);
        if n < 1 {
            usage_error_str("invalid block size");
        }
        self.io_block_size = n as usize;
    }

    fn opt_format(&mut self, arg: &[u8]) {
        let lower: Vec<u8> = arg.iter().map(|b| b.to_ascii_lowercase()).collect();
        let f = match lower.as_slice() {
            b"crc" => Fmt::CrcAscii,
            b"newc" => Fmt::NewAscii,
            b"odc" => Fmt::OldAscii,
            b"bin" => Fmt::Binary,
            b"ustar" => Fmt::Ustar,
            b"tar" => Fmt::Tar,
            b"hpodc" => Fmt::HpOldAscii,
            b"hpbin" => Fmt::HpBinary,
            _ => {
                let mut m = b"invalid archive format `".to_vec();
                m.extend_from_slice(arg);
                m.extend_from_slice(
                    b"'; valid formats are:\ncrc newc odc bin ustar tar (all-caps also recognized)",
                );
                usage_error(&m);
            }
        };
        self.set_format(f);
    }

    fn opt_owner(&mut self, arg: &[u8]) {
        if self.no_chown_flag {
            usage_error_str("--owner cannot be used with --no-preserve-owner");
        }
        match parse_user_spec(arg) {
            Ok((u, g)) => {
                if let Some(uid) = u {
                    self.set_owner = uid;
                    self.set_owner_flag = true;
                }
                if let Some(gid) = g {
                    self.set_group = gid;
                    self.set_group_flag = true;
                }
            }
            Err(e) => {
                let mut m = arg.to_vec();
                m.extend_from_slice(b": ");
                m.extend_from_slice(e.as_bytes());
                usage_error(&m);
            }
        }
    }

    fn opt_warning(&mut self, arg: &[u8]) {
        if warn_control(arg, &mut self.warn_option) {
            let mut m = b"Invalid value for --warning option: ".to_vec();
            m.extend_from_slice(arg);
            usage_error(&m);
        }
    }

    fn opt_message(&mut self, arg: &[u8]) {
        // set_new_media_message: split at the first "%d".
        let mut split: Option<usize> = None;
        let mut prev_pct = false;
        for (i, &b) in arg.iter().enumerate() {
            if b == b'd' && prev_pct {
                split = Some(i);
                break;
            }
            prev_pct = b == b'%';
        }
        match split {
            None => self.new_media_message = Some(arg.to_vec()),
            Some(i) => {
                self.new_media_message_with_number = Some(arg[..i - 1].to_vec());
                self.new_media_message_after_number = Some(arg[i + 1..].to_vec());
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* warn_control (main.c)                                               */
/* ------------------------------------------------------------------ */

const CPIO_WARN_TRUNCATE: u32 = 0x01;
const CPIO_WARN_INTERDIR: u32 = 0x02;
const CPIO_WARN_ALL: u32 = u32::MAX;

fn warn_control(arg: &[u8], warn_option: &mut u32) -> bool {
    // Returns true on invalid value.
    if arg == b"none" {
        *warn_option = 0;
        return false;
    }
    let offset = if arg.len() > 2 && &arg[..3] == b"no-" {
        3
    } else {
        0
    };
    let name = &arg[offset..];
    let flag = match name {
        b"none" => CPIO_WARN_ALL,
        b"truncate" => CPIO_WARN_TRUNCATE,
        b"all" => CPIO_WARN_ALL,
        b"interdir" => CPIO_WARN_INTERDIR,
        _ => return true,
    };
    if offset != 0 {
        *warn_option &= !flag;
    } else {
        *warn_option |= flag;
    }
    false
}

/* ------------------------------------------------------------------ */
/* parse_user_spec (userspec.c)                                        */
/* ------------------------------------------------------------------ */

fn isnumber_p(s: &[u8]) -> bool {
    s.iter().all(|b| b.is_ascii_digit())
}

/// Returns (uid, gid) for the components that were specified.
fn parse_user_spec(spec: &[u8]) -> Result<(Option<u32>, Option<u32>), &'static str> {
    // Find separator: first ':' else first '.'.
    let sep_pos = spec
        .iter()
        .position(|&b| b == b':')
        .or_else(|| spec.iter().position(|&b| b == b'.'));

    let (u_part, g_part) = match sep_pos {
        Some(i) => (&spec[..i], &spec[i + 1..]),
        None => (spec, &[][..]),
    };
    let has_sep = sep_pos.is_some();

    let u: Option<&[u8]> = if u_part.is_empty() {
        None
    } else {
        Some(u_part)
    };
    let g: Option<&[u8]> = if !has_sep || g_part.is_empty() {
        None
    } else {
        Some(g_part)
    };

    if u.is_none() && g.is_none() {
        return Err("can not omit both user and group");
    }

    let mut uid_out: Option<u32> = None;
    let mut gid_out: Option<u32> = None;
    let mut error_msg: Option<&'static str> = None;

    if let Some(us) = u {
        // Strip a single leading '+' (numeric-only lookup).
        let numeric_only = us.first() == Some(&b'+');
        let uname: &[u8] = if numeric_only { &us[1..] } else { us };

        let pwd = if numeric_only {
            None
        } else {
            sigmaos_cpio_lib::ffi::getpwnam(uname)
        };

        match pwd {
            None => {
                if !isnumber_p(uname) {
                    error_msg = Some("invalid user");
                } else {
                    let use_login_group = has_sep && g.is_none();
                    if use_login_group {
                        error_msg = Some("cannot get the login group of a numeric UID");
                    } else {
                        uid_out = Some(atoi_u32(uname));
                    }
                }
            }
            Some((_name, pw_uid, pw_gid)) => {
                uid_out = Some(pw_uid);
                if g.is_none() && has_sep {
                    // Login group of the named user.
                    gid_out = Some(pw_gid);
                }
            }
        }
        sigmaos_cpio_lib::ffi::end_passwd();
    }

    if let Some(gs) = g {
        if error_msg.is_none() {
            let numeric_only = gs.first() == Some(&b'+');
            let gname: &[u8] = if numeric_only { &gs[1..] } else { gs };
            let grp = if numeric_only {
                None
            } else {
                sigmaos_cpio_lib::ffi::getgrnam(gname)
            };
            match grp {
                None => {
                    if !isnumber_p(gname) {
                        error_msg = Some("invalid group");
                    } else {
                        gid_out = Some(atoi_u32(gname));
                    }
                }
                Some((_name, gr_gid)) => {
                    gid_out = Some(gr_gid);
                }
            }
            sigmaos_cpio_lib::ffi::end_group();
        }
    }

    if let Some(e) = error_msg {
        return Err(e);
    }
    Ok((uid_out, gid_out))
}

fn atoi_u32(s: &[u8]) -> u32 {
    // C atoi on an all-digit string; saturating is fine for uid/gid.
    let mut v: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            break;
        }
        v = v.saturating_mul(10).saturating_add((b - b'0') as u64);
    }
    v.min(u32::MAX as u64) as u32
}

/* ------------------------------------------------------------------ */
/* Long option table (main.c order)                                    */
/* ------------------------------------------------------------------ */

enum Action {
    Flag(u8),               // short-option letter semantics
    LongOnly(&'static str), // pseudo-key for long-only options
}

struct LongOpt {
    name: &'static str,
    takes_arg: bool,
    action: Action,
}

const LONG_OPTS: &[LongOpt] = &[
    LongOpt {
        name: "create",
        takes_arg: false,
        action: Action::Flag(b'o'),
    },
    LongOpt {
        name: "extract",
        takes_arg: false,
        action: Action::Flag(b'i'),
    },
    LongOpt {
        name: "pass-through",
        takes_arg: false,
        action: Action::Flag(b'p'),
    },
    LongOpt {
        name: "list",
        takes_arg: false,
        action: Action::Flag(b't'),
    },
    LongOpt {
        name: "directory",
        takes_arg: true,
        action: Action::Flag(b'D'),
    },
    LongOpt {
        name: "force-local",
        takes_arg: false,
        action: Action::LongOnly("force-local"),
    },
    LongOpt {
        name: "format",
        takes_arg: true,
        action: Action::Flag(b'H'),
    },
    LongOpt {
        name: "block-size",
        takes_arg: true,
        action: Action::LongOnly("block-size"),
    },
    LongOpt {
        name: "dot",
        takes_arg: false,
        action: Action::Flag(b'V'),
    },
    LongOpt {
        name: "io-size",
        takes_arg: true,
        action: Action::Flag(b'C'),
    },
    LongOpt {
        name: "quiet",
        takes_arg: false,
        action: Action::LongOnly("quiet"),
    },
    LongOpt {
        name: "verbose",
        takes_arg: false,
        action: Action::Flag(b'v'),
    },
    LongOpt {
        name: "warning",
        takes_arg: true,
        action: Action::Flag(b'W'),
    },
    LongOpt {
        name: "owner",
        takes_arg: true,
        action: Action::Flag(b'R'),
    },
    LongOpt {
        name: "file",
        takes_arg: true,
        action: Action::Flag(b'F'),
    },
    LongOpt {
        name: "message",
        takes_arg: true,
        action: Action::Flag(b'M'),
    },
    LongOpt {
        name: "rsh-command",
        takes_arg: true,
        action: Action::LongOnly("rsh-command"),
    },
    LongOpt {
        name: "nonmatching",
        takes_arg: false,
        action: Action::Flag(b'f'),
    },
    LongOpt {
        name: "numeric-uid-gid",
        takes_arg: false,
        action: Action::Flag(b'n'),
    },
    LongOpt {
        name: "pattern-file",
        takes_arg: true,
        action: Action::Flag(b'E'),
    },
    LongOpt {
        name: "only-verify-crc",
        takes_arg: false,
        action: Action::LongOnly("only-verify-crc"),
    },
    LongOpt {
        name: "rename",
        takes_arg: false,
        action: Action::Flag(b'r'),
    },
    LongOpt {
        name: "rename-batch-file",
        takes_arg: true,
        action: Action::LongOnly("rename-batch-file"),
    },
    LongOpt {
        name: "swap",
        takes_arg: false,
        action: Action::Flag(b'b'),
    },
    LongOpt {
        name: "swap-bytes",
        takes_arg: false,
        action: Action::Flag(b's'),
    },
    LongOpt {
        name: "swap-halfwords",
        takes_arg: false,
        action: Action::Flag(b'S'),
    },
    LongOpt {
        name: "to-stdout",
        takes_arg: false,
        action: Action::LongOnly("to-stdout"),
    },
    LongOpt {
        name: "append",
        takes_arg: false,
        action: Action::Flag(b'A'),
    },
    LongOpt {
        name: "renumber-inodes",
        takes_arg: false,
        action: Action::LongOnly("renumber-inodes"),
    },
    LongOpt {
        name: "ignore-devno",
        takes_arg: false,
        action: Action::LongOnly("ignore-devno"),
    },
    LongOpt {
        name: "ignore-dirnlink",
        takes_arg: false,
        action: Action::LongOnly("ignore-dirnlink"),
    },
    LongOpt {
        name: "device-independent",
        takes_arg: false,
        action: Action::LongOnly("device-independent"),
    },
    LongOpt {
        name: "reproducible",
        takes_arg: false,
        action: Action::LongOnly("device-independent"),
    },
    LongOpt {
        name: "link",
        takes_arg: false,
        action: Action::Flag(b'l'),
    },
    LongOpt {
        name: "absolute-filenames",
        takes_arg: false,
        action: Action::LongOnly("absolute-filenames"),
    },
    LongOpt {
        name: "no-absolute-filenames",
        takes_arg: false,
        action: Action::LongOnly("no-absolute-filenames"),
    },
    LongOpt {
        name: "null",
        takes_arg: false,
        action: Action::Flag(b'0'),
    },
    LongOpt {
        name: "dereference",
        takes_arg: false,
        action: Action::Flag(b'L'),
    },
    LongOpt {
        name: "reset-access-time",
        takes_arg: false,
        action: Action::Flag(b'a'),
    },
    LongOpt {
        name: "preserve-modification-time",
        takes_arg: false,
        action: Action::Flag(b'm'),
    },
    LongOpt {
        name: "make-directories",
        takes_arg: false,
        action: Action::Flag(b'd'),
    },
    LongOpt {
        name: "no-preserve-owner",
        takes_arg: false,
        action: Action::LongOnly("no-preserve-owner"),
    },
    LongOpt {
        name: "unconditional",
        takes_arg: false,
        action: Action::Flag(b'u'),
    },
    LongOpt {
        name: "sparse",
        takes_arg: false,
        action: Action::LongOnly("sparse"),
    },
];

/// argp built-in options, appended after the table for matching.
const BUILTIN_OPTS: &[(&str, Builtin)] = &[
    ("help", Builtin::Help),
    ("usage", Builtin::Usage),
    ("version", Builtin::Version),
    ("program-name", Builtin::ProgramName),
];

#[derive(Clone, Copy, PartialEq)]
enum Builtin {
    Help,
    Usage,
    Version,
    ProgramName,
}

fn short_takes_arg(c: u8) -> bool {
    matches!(
        c,
        b'D' | b'E' | b'F' | b'H' | b'I' | b'M' | b'O' | b'R' | b'W' | b'C'
    )
}

fn is_known_short(c: u8) -> bool {
    matches!(
        c,
        b'0' | b'a'
            | b'A'
            | b'b'
            | b'B'
            | b'c'
            | b'C'
            | b'd'
            | b'D'
            | b'E'
            | b'f'
            | b'F'
            | b'H'
            | b'i'
            | b'I'
            | b'l'
            | b'L'
            | b'm'
            | b'M'
            | b'n'
            | b'o'
            | b'O'
            | b'p'
            | b'r'
            | b'R'
            | b's'
            | b'S'
            | b't'
            | b'u'
            | b'v'
            | b'V'
            | b'W'
    )
}

fn apply_opt(ctx: &mut Ctx, c: u8, arg: Option<&[u8]>) {
    match c {
        b'0' => ctx.name_end = 0,
        b'a' => ctx.reset_time_flag = true,
        b'A' => ctx.append_flag = true,
        b'b' => {
            ctx.swap_bytes_flag = true;
            ctx.swap_halfwords_flag = true;
        }
        b'B' => ctx.io_block_size = 5120,
        b'c' => {
            // -c: old portable ASCII format (odc; SVR4_COMPAT undefined).
            ctx.set_format(Fmt::OldAscii);
        }
        b'C' => ctx.opt_io_size(arg.unwrap()),
        b'd' => ctx.create_dir_flag = true,
        b'D' => ctx.change_directory = Some(arg.unwrap().to_vec()),
        b'E' => ctx.pattern_file = Some(arg.unwrap().to_vec()),
        b'F' => ctx.archive_name = Some(arg.unwrap().to_vec()),
        b'f' => ctx.copy_matching_files = false,
        b'H' => ctx.opt_format(arg.unwrap()),
        b'i' => ctx.set_mode(Mode::CopyIn),
        b'I' => ctx.input_archive_name = Some(arg.unwrap().to_vec()),
        b'l' => ctx.link_flag = true,
        b'L' => ctx.xstat_is_stat = true,
        b'm' => ctx.retain_time_flag = true,
        b'M' => ctx.opt_message(arg.unwrap()),
        b'n' => ctx.numeric_uid = true,
        b'o' => ctx.set_mode(Mode::CopyOut),
        b'O' => ctx.output_archive_name = Some(arg.unwrap().to_vec()),
        b'p' => ctx.set_mode(Mode::CopyPass),
        b'r' => ctx.rename_flag = true,
        b'R' => ctx.opt_owner(arg.unwrap()),
        b's' => ctx.swap_bytes_flag = true,
        b'S' => ctx.swap_halfwords_flag = true,
        b't' => ctx.table_flag = true,
        b'u' => ctx.unconditional_flag = true,
        b'v' => ctx.verbose_flag = true,
        b'V' => ctx.dot_flag = true,
        b'W' => ctx.opt_warning(arg.unwrap()),
        _ => unreachable!(),
    }
}

fn apply_long_only(ctx: &mut Ctx, key: &str, arg: Option<&[u8]>) {
    match key {
        "force-local" => ctx.force_local_option = true,
        "block-size" => ctx.opt_block_size(arg.unwrap()),
        "quiet" => ctx.quiet_flag = true,
        "rsh-command" => ctx.rsh_command = Some(arg.unwrap().to_vec()),
        "rename-batch-file" => ctx.rename_batch_file = Some(arg.unwrap().to_vec()),
        "to-stdout" => ctx.to_stdout_option = true,
        "no-preserve-owner" => {
            if ctx.set_owner_flag || ctx.set_group_flag {
                usage_error_str("--no-preserve-owner cannot be used with --owner");
            }
            ctx.no_chown_flag = true;
        }
        "sparse" => ctx.sparse_flag = true,
        "absolute-filenames" => ctx.no_abs_paths_flag = false,
        "no-absolute-filenames" => ctx.no_abs_paths_flag = true,
        "device-independent" => {
            ctx.ignore_devno_option = true;
            ctx.renumber_inodes_option = true;
            ctx.ignore_dirnlink_option = true;
        }
        "renumber-inodes" => ctx.renumber_inodes_option = true,
        "ignore-devno" => ctx.ignore_devno_option = true,
        "ignore-dirnlink" => ctx.ignore_dirnlink_option = true,
        "only-verify-crc" => ctx.only_verify_crc_flag = true,
        _ => unreachable!(),
    }
}

fn apply_long(ctx: &mut Ctx, opt: &LongOpt, arg: Option<&[u8]>) {
    match opt.action {
        Action::Flag(c) => apply_opt(ctx, c, arg),
        Action::LongOnly(key) => apply_long_only(ctx, key, arg),
    }
}

/* ------------------------------------------------------------------ */
/* Argument scanning (argp ARGP_IN_ORDER emulation)                    */
/* ------------------------------------------------------------------ */

/// Resolve a long-option token (text before any '='). Returns the
/// matched table index, a builtin, or reports the argp-style error.
fn resolve_long(tok: &[u8], disp: &[u8]) -> Result<usize, Builtin> {
    // Exact match first.
    for (i, o) in LONG_OPTS.iter().enumerate() {
        if o.name.as_bytes() == tok {
            return Ok(i);
        }
    }
    for &(name, b) in BUILTIN_OPTS {
        if name.as_bytes() == tok {
            return Err(b);
        }
    }
    // Unique prefix among table options, then builtins.
    let mut matches: Vec<usize> = Vec::new();
    for (i, o) in LONG_OPTS.iter().enumerate() {
        if o.name.len() > tok.len() && o.name.as_bytes().starts_with(tok) {
            matches.push(i);
        }
    }
    let mut builtins: Vec<Builtin> = Vec::new();
    for &(name, b) in BUILTIN_OPTS {
        if name.len() > tok.len() && name.as_bytes().starts_with(tok) {
            builtins.push(b);
        }
    }
    let total = matches.len() + builtins.len();
    if total == 0 {
        let mut m = b"unrecognized option '--".to_vec();
        m.extend_from_slice(disp);
        m.push(b'\'');
        argp_error(&m);
    }
    if total > 1 {
        let mut m = b"option '--".to_vec();
        m.extend_from_slice(disp);
        m.extend_from_slice(b"' is ambiguous; possibilities: ");
        let mut names: Vec<&[u8]> = matches
            .iter()
            .map(|&i| LONG_OPTS[i].name.as_bytes())
            .collect();
        for b in &builtins {
            names.push(match b {
                Builtin::Help => b"help",
                Builtin::Usage => b"usage",
                Builtin::Version => b"version",
                Builtin::ProgramName => b"program-name",
            });
        }
        for name in names {
            m.extend_from_slice(b"'--");
            m.extend_from_slice(name);
            m.push(b'\'');
            m.push(b' ');
        }
        m.pop(); // trailing space
        argp_error(&m);
    }
    if !matches.is_empty() {
        Ok(matches[0])
    } else {
        Err(builtins[0])
    }
}

/// Scan argv[1..]; returns (Ctx, operands as Vec<Vec<u8>>).
/// IN_ORDER: option processing stops permanently at the first
/// non-option operand or after a bare `--`.
fn parse_args(argv: &[Vec<u8>]) -> (Ctx, Vec<Vec<u8>>) {
    let mut ctx = Ctx::new();
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut i = 0;
    let n = argv.len();

    while i < n {
        let arg = &argv[i];
        i += 1;

        if arg.as_slice() == b"--" {
            // Everything after is an operand.
            operands.extend_from_slice(&argv[i..]);
            break;
        }
        if arg.len() < 2 || arg[0] != b'-' {
            // First non-option operand: IN_ORDER stops option parsing.
            operands.push(arg.clone());
            operands.extend_from_slice(&argv[i..]);
            break;
        }
        if arg.starts_with(b"--") {
            // Long option.
            let body = &arg[2..];
            let eq = body.iter().position(|&b| b == b'=');
            let (tok, inline) = match eq {
                Some(p) => (&body[..p], Some(body[p + 1..].to_vec())),
                None => (body, None),
            };
            if tok.is_empty() {
                // "--=x" or bare handled above; "--=" is an operand? argp
                // treats it as unrecognized option '--='.
                argp_error(b"unrecognized option '--='");
            }
            match resolve_long(tok, body) {
                Ok(idx) => {
                    let opt = &LONG_OPTS[idx];
                    let val = if opt.takes_arg {
                        match inline {
                            Some(v) => Some(v),
                            None => {
                                if i >= n {
                                    let mut m = b"option '--".to_vec();
                                    m.extend_from_slice(opt.name.as_bytes());
                                    m.extend_from_slice(b"' requires an argument");
                                    argp_error(&m);
                                }
                                let v = argv[i].clone();
                                i += 1;
                                Some(v)
                            }
                        }
                    } else {
                        if inline.is_some() {
                            // argp: "option '--x' doesn't allow an argument"
                            let mut m = b"option '--".to_vec();
                            m.extend_from_slice(opt.name.as_bytes());
                            m.extend_from_slice(b"' doesn't allow an argument");
                            argp_error(&m);
                        }
                        None
                    };
                    apply_long(&mut ctx, opt, val.as_deref());
                }
                Err(b) => {
                    if b == Builtin::ProgramName {
                        // --program-name takes a required argument.
                        let val = match inline {
                            Some(v) => v,
                            None => {
                                if i >= n {
                                    argp_error(b"option '--program-name' requires an argument");
                                }
                                let v = argv[i].clone();
                                i += 1;
                                v
                            }
                        };
                        set_program_name_arg(&val);
                        continue;
                    }
                    if inline.is_some() {
                        let name = match b {
                            Builtin::Help => "help",
                            Builtin::Usage => "usage",
                            Builtin::Version => "version",
                            Builtin::ProgramName => "program-name",
                        };
                        let mut m = b"option '--".to_vec();
                        m.extend_from_slice(name.as_bytes());
                        m.extend_from_slice(b"' doesn't allow an argument");
                        argp_error(&m);
                    }
                    match b {
                        Builtin::Help => {
                            {
                                use std::io::Write;
                                let _ = std::io::stdout().write_all(&usage_text());
                            }
                            std::process::exit(0);
                        }
                        Builtin::Usage => {
                            {
                                use std::io::Write;
                                let _ = std::io::stdout().write_all(&usage_line());
                            }
                            std::process::exit(0);
                        }
                        Builtin::Version => {
                            print!("{}", VERSION);
                            std::process::exit(0);
                        }
                        Builtin::ProgramName => unreachable!(),
                    }
                }
            }
            continue;
        }

        // Short option cluster: arg[1..].
        let cluster = &arg[1..];
        let mut j = 0;
        while j < cluster.len() {
            let c = cluster[j];
            j += 1;
            if c == b'?' {
                {
                    use std::io::Write;
                    let _ = std::io::stdout().write_all(&usage_text());
                }
                std::process::exit(0);
            }
            if !is_known_short(c) {
                let mut m = b"invalid option -- '".to_vec();
                m.push(c);
                m.push(b'\'');
                argp_error(&m);
            }
            if short_takes_arg(c) {
                // Argument is rest of cluster, or next argv element.
                let val: Vec<u8> = if j < cluster.len() {
                    cluster[j..].to_vec()
                } else {
                    if i >= n {
                        let mut m = b"option requires an argument -- '".to_vec();
                        m.push(c);
                        m.push(b'\'');
                        argp_error(&m);
                    }
                    let v = argv[i].clone();
                    i += 1;
                    v
                };
                apply_opt(&mut ctx, c, Some(&val));
                break; // rest of cluster consumed as the argument
            } else {
                apply_opt(&mut ctx, c, None);
            }
        }
    }

    (ctx, operands)
}

/// Full --help text with the resolved short program name.
fn usage_text() -> Vec<u8> {
    let name = short_name();
    let mut out = b"Usage: ".to_vec();
    out.extend_from_slice(&name);
    out.extend_from_slice(&USAGE.as_bytes()["Usage: cpio".len()..]);
    out
}

fn usage_line() -> Vec<u8> {
    let name = short_name();
    let mut out = b"Usage: ".to_vec();
    out.extend_from_slice(&name);
    out.extend_from_slice(
        b" [-ioptBcvVbfnrsSAl0aLdmu?] [-C NUMBER] [-D DIR] [-H FORMAT]\n            [-R [USER][:.][GROUP]] [-W FLAG] [-F [[USER@]HOST:]FILE-NAME]\n            [-M STRING] [-I [[USER@]HOST:]FILE-NAME] [-E FILE]\n            [-O [[USER@]HOST:]FILE-NAME] [--extract] [--create]\n            [--pass-through] [--list] [--block-size=BLOCK-SIZE]\n            [destination-directory]\n",
    );
    out
}

/* ------------------------------------------------------------------ */
/* process_args tail (mode resolution + usage checks)                  */
/* ------------------------------------------------------------------ */

fn check_usage(cond: bool, opt: &str, mode_opt: &str) {
    if cond {
        let mut m = opt.as_bytes().to_vec();
        m.extend_from_slice(b" is meaningless with ");
        m.extend_from_slice(mode_opt.as_bytes());
        usage_error(&m);
    }
}

fn main() {
    let mut args_iter = std::env::args_os();
    let arg0_os = args_iter.next().unwrap_or_else(|| OsString::from("cpio"));
    let argv_os: Vec<OsString> = args_iter.collect();
    let argv: Vec<Vec<u8>> = argv_os
        .iter()
        .map(|a| a.as_os_str().as_bytes().to_vec())
        .collect();

    if let Ok(mut g) = ARG0.write() {
        *g = arg0_os.as_os_str().as_bytes().to_vec();
    }
    sigmaos_cpio_lib::set_program_name(arg0_os.as_os_str().as_bytes());

    let (mut ctx, operands) = parse_args(&argv);
    let argc_operands = operands.len();

    // Mode resolution.
    let mode = if let Some(m) = ctx.copy_function {
        m
    } else if ctx.table_flag {
        Mode::CopyIn
    } else {
        usage_error_str("You must specify one of -oipt options.");
    };

    let mut patterns: Vec<Vec<u8>> = Vec::new();
    let mut directory_name: Vec<u8> = Vec::new();

    match mode {
        Mode::CopyIn => {
            check_usage(ctx.link_flag, "--link", "--extract");
            check_usage(ctx.reset_time_flag, "--reset", "--extract");
            check_usage(ctx.xstat_is_stat, "--dereference", "--extract");
            check_usage(ctx.append_flag, "--append", "--extract");
            check_usage(ctx.output_archive_name.is_some(), "-O", "--extract");
            check_usage(ctx.renumber_inodes_option, "--renumber-inodes", "--extract");
            check_usage(ctx.ignore_devno_option, "--ignore-devno", "--extract");
            if ctx.to_stdout_option {
                check_usage(ctx.create_dir_flag, "--make-directories", "--to-stdout");
                check_usage(ctx.rename_flag, "--rename", "--to-stdout");
                check_usage(ctx.no_chown_flag, "--no-preserve-owner", "--to-stdout");
                check_usage(
                    ctx.set_owner_flag || ctx.set_group_flag,
                    "--owner",
                    "--to-stdout",
                );
                check_usage(
                    ctx.retain_time_flag,
                    "--preserve-modification-time",
                    "--to-stdout",
                );
            }
            if ctx.archive_name.is_some() && ctx.input_archive_name.is_some() {
                usage_error_str("Both -I and -F are used in copy-in mode");
            }
            patterns = operands;
            if ctx.input_archive_name.is_some() {
                ctx.archive_name = ctx.input_archive_name.clone();
            }
        }
        Mode::CopyOut => {
            if !operands.is_empty() {
                usage_error_str("Too many arguments");
            }
            check_usage(ctx.create_dir_flag, "--make-directories", "--create");
            check_usage(ctx.rename_flag, "--rename", "--create");
            check_usage(ctx.table_flag, "--list", "--create");
            check_usage(ctx.unconditional_flag, "--unconditional", "--create");
            check_usage(ctx.link_flag, "--link", "--create");
            check_usage(ctx.sparse_flag, "--sparse", "--create");
            check_usage(
                ctx.retain_time_flag,
                "--preserve-modification-time",
                "--create",
            );
            check_usage(ctx.no_chown_flag, "--no-preserve-owner", "--create");
            check_usage(ctx.swap_bytes_flag, "--swap-bytes (--swap)", "--create");
            check_usage(
                ctx.swap_halfwords_flag,
                "--swap-halfwords (--swap)",
                "--create",
            );
            check_usage(ctx.to_stdout_option, "--to-stdout", "--create");
            if ctx.append_flag && ctx.archive_name.is_none() && ctx.output_archive_name.is_none() {
                usage_error_str(
                    "--append is used but no archive file name is given (use -F or -O options)",
                );
            }
            check_usage(
                ctx.rename_batch_file.is_some(),
                "--rename-batch-file",
                "--create",
            );
            check_usage(ctx.input_archive_name.is_some(), "-I", "--create");
            if ctx.archive_name.is_some() && ctx.output_archive_name.is_some() {
                usage_error_str("Both -O and -F are used in copy-out mode");
            }
            if ctx.archive_format == Fmt::Unknown {
                ctx.archive_format = Fmt::Binary;
            }
            if ctx.output_archive_name.is_some() {
                ctx.archive_name = ctx.output_archive_name.clone();
            }
            if !stores_inode(ctx.archive_format) {
                ctx.renumber_inodes_option = false;
                ctx.ignore_devno_option = false;
            }
        }
        Mode::CopyPass => {
            if argc_operands > 1 {
                usage_error_str("Too many arguments");
            } else if argc_operands < 1 {
                usage_error_str("Not enough arguments");
            }
            if ctx.archive_format != Fmt::Unknown {
                usage_error_str(
                    "Archive format is not specified in copy-pass mode (use --format option)",
                );
            }
            check_usage(
                ctx.swap_bytes_flag,
                "--swap-bytes (--swap)",
                "--pass-through",
            );
            check_usage(
                ctx.swap_halfwords_flag,
                "--swap-halfwords (--swap)",
                "--pass-through",
            );
            check_usage(ctx.table_flag, "--list", "--pass-through");
            check_usage(ctx.rename_flag, "--rename", "--pass-through");
            check_usage(ctx.append_flag, "--append", "--pass-through");
            check_usage(
                ctx.rename_batch_file.is_some(),
                "--rename-batch-file",
                "--pass-through",
            );
            check_usage(
                ctx.no_abs_paths_flag,
                "--no-absolute-pathnames",
                "--pass-through",
            );
            check_usage(
                ctx.no_abs_paths_flag,
                "--absolute-pathnames",
                "--pass-through",
            );
            check_usage(ctx.to_stdout_option, "--to-stdout", "--pass-through");
            check_usage(
                ctx.renumber_inodes_option,
                "--renumber-inodes",
                "--pass-through",
            );
            check_usage(ctx.ignore_devno_option, "--ignore-devno", "--pass-through");
            directory_name = operands.into_iter().next().unwrap_or_default();
        }
    }

    // -F can be used only with --create or --extract.
    if ctx.archive_name.is_some() && mode == Mode::CopyPass {
        sigmaos_cpio_lib::error_msg(b"-F can be used only with --create or --extract");
        std::process::exit(2);
    }

    // Non-root users cannot give away files unless -R/-G was given.
    if !ctx.set_owner_flag && !ctx.set_group_flag && sigmaos_cpio_lib::ffi::geteuid() != 0 {
        ctx.no_chown_flag = true;
    }

    let opts = Opts {
        mode: Some(mode),
        archive_format: ctx.archive_format,
        io_block_size: ctx.io_block_size,
        name_end: ctx.name_end,
        copy_matching_files: ctx.copy_matching_files,
        archive_name: ctx.archive_name,
        input_archive_name: ctx.input_archive_name,
        output_archive_name: ctx.output_archive_name,
        change_directory: ctx.change_directory,
        patterns,
        pattern_file: ctx.pattern_file,
        directory_name,
        link_flag: ctx.link_flag,
        rename_flag: ctx.rename_flag,
        rename_batch_file: ctx.rename_batch_file,
        table_flag: ctx.table_flag,
        unconditional_flag: ctx.unconditional_flag,
        verbose_flag: ctx.verbose_flag,
        dot_flag: ctx.dot_flag,
        retain_time_flag: ctx.retain_time_flag,
        append_flag: ctx.append_flag,
        swap_bytes_flag: ctx.swap_bytes_flag,
        swap_halfwords_flag: ctx.swap_halfwords_flag,
        sparse_flag: ctx.sparse_flag,
        quiet_flag: ctx.quiet_flag,
        only_verify_crc_flag: ctx.only_verify_crc_flag,
        no_abs_paths_flag: ctx.no_abs_paths_flag,
        set_owner_flag: ctx.set_owner_flag,
        set_owner: ctx.set_owner,
        set_group_flag: ctx.set_group_flag,
        set_group: ctx.set_group,
        no_chown_flag: ctx.no_chown_flag,
        create_dir_flag: ctx.create_dir_flag,
        numeric_uid: ctx.numeric_uid,
        reset_time_flag: ctx.reset_time_flag,
        to_stdout_option: ctx.to_stdout_option,
        xstat_is_stat: ctx.xstat_is_stat,
        renumber_inodes_option: ctx.renumber_inodes_option,
        ignore_devno_option: ctx.ignore_devno_option,
        ignore_dirnlink_option: ctx.ignore_dirnlink_option,
        warn_option: ctx.warn_option,
        new_media_message: ctx.new_media_message,
        new_media_message_with_number: ctx.new_media_message_with_number,
        new_media_message_after_number: ctx.new_media_message_after_number,
        rsh_command: ctx.rsh_command,
    };

    let mut engine = Engine::new(opts, mode);
    engine.run();
    std::process::exit(sigmaos_cpio_lib::exit_status());
}

fn stores_inode(f: Fmt) -> bool {
    matches!(f, Fmt::NewAscii | Fmt::CrcAscii | Fmt::Tar | Fmt::Ustar)
}
