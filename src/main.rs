//! cpio — SigmaOS cpio(1)-compatible newc archive tool.
//!
//! Usage mirrors GNU cpio: `cpio -o > archive` reads a newline-separated
//! file list from stdin; `cpio -i < archive` extracts; `cpio -t < archive`
//! lists members. Only the `newc` format is supported (the Debian default).

use sigmaos_cpio_lib as cpio;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode: Option<char> = None;
    let mut list = false;
    let mut extract = false;
    let mut make_dirs = false;
    let mut quiet = false;
    let mut absolute = false;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-o" | "--create" => mode = Some('o'),
            "-i" | "--extract" => {
                mode = Some('i');
                extract = true;
            }
            "-t" | "--list" => {
                mode = Some('t');
                list = true;
            }
            "-d" | "--make-directories" => make_dirs = true,
            "--quiet" | "-q" => quiet = true,
            "--no-absolute-filenames" => absolute = false,
            "--absolute-filenames" => absolute = true,
            "-v" | "--verbose" => {}
            "--version" => {
                println!("cpio (SigmaOS) 0.1.0 — newc format only");
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" | "--usage" => {
                eprintln!(
                    "Usage: cpio -o > archive   (names on stdin)\n\
                     \x20      cpio -i < archive   (extract to cwd)\n\
                     \x20      cpio -t < archive   (list members)\n\
                     Options: -d make directories, --absolute-filenames,\n\
                     \x20        --no-absolute-filenames (default), --quiet"
                );
                return ExitCode::SUCCESS;
            }
            _ if a.starts_with('-') => {
                // combined short opts like -it, -id, -o
                let chars: Vec<char> = a[1..].chars().collect();
                let mut ok = true;
                for c in chars {
                    match c {
                        'o' => mode = Some('o'),
                        'i' => {
                            mode = Some('i');
                            extract = true;
                        }
                        't' => {
                            mode = Some('t');
                            list = true;
                        }
                        'd' => make_dirs = true,
                        'q' => quiet = true,
                        'v' => {}
                        _ => {
                            eprintln!("cpio: invalid option -- '{c}'");
                            ok = false;
                        }
                    }
                }
                if !ok {
                    return ExitCode::from(1);
                }
            }
            _ => files.push(a.clone()),
        }
        i += 1;
    }
    let _ = list;
    let _ = make_dirs; // directories are always created on extract
    match mode {
        Some('o') => do_create(&files, quiet),
        Some('i') => do_extract(absolute, quiet),
        Some('t') => do_list(quiet),
        _ => {
            eprintln!("cpio: you must specify one of -o, -i or -t");
            ExitCode::from(1)
        }
    }
}

fn do_create(files: &[String], quiet: bool) -> ExitCode {
    // File list: argv names take precedence; otherwise read stdin lines.
    let names: Vec<String> = if !files.is_empty() {
        files.to_vec()
    } else {
        let stdin = std::io::stdin();
        let mut v = Vec::new();
        for line in BufReader::new(stdin.lock()).lines() {
            match line {
                Ok(l) => {
                    let l = l.trim().to_string();
                    if !l.is_empty() {
                        v.push(l);
                    }
                }
                Err(e) => {
                    eprintln!("cpio: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        v
    };
    let mut entries = Vec::new();
    let mut failed = false;
    for name in &names {
        let p = PathBuf::from(name);
        match cpio::entry_from_path(&p, name) {
            Ok(e) => entries.push(e),
            Err(e) => {
                if !quiet {
                    eprintln!("cpio: {name}: {e}");
                }
                failed = true;
            }
        }
    }
    // For directory args, include their contents recursively.
    let mut expanded = Vec::new();
    for name in &names {
        let p = PathBuf::from(name);
        if p.is_dir() {
            match cpio::collect_tree(&p, Path::new("")) {
                Ok(mut es) => expanded.append(&mut es),
                Err(e) => {
                    if !quiet {
                        eprintln!("cpio: {name}: {e}");
                    }
                    failed = true;
                }
            }
        }
    }
    if expanded.is_empty() {
        entries.shrink_to_fit();
    } else {
        // Replace dir entries with full tree listing (dir entry first is
        // already in `entries`; expanded includes it too — dedup by name).
        let mut seen = std::collections::BTreeSet::new();
        let mut all = Vec::new();
        for e in entries.into_iter().chain(expanded) {
            if seen.insert(e.name.clone()) {
                all.push(e);
            }
        }
        entries = all;
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    match cpio::write_archive(&mut lock, &entries) {
        Ok(()) => {
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("cpio: write failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn read_all_entries() -> cpio::ComponentResult<Vec<cpio::Entry>> {
    let stdin = std::io::stdin();
    let mut buf = Vec::new();
    stdin.lock().read_to_end(&mut buf)?;
    cpio::read_archive(&buf[..])
}

fn do_extract(absolute: bool, quiet: bool) -> ExitCode {
    match read_all_entries() {
        Ok(entries) => {
            let dest = Path::new(".");
            match cpio::extract_archive(&entries, dest, absolute) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    if !quiet {
                        eprintln!("cpio: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            if !quiet {
                eprintln!("cpio: {e}");
            }
            ExitCode::from(1)
        }
    }
}

fn do_list(quiet: bool) -> ExitCode {
    match read_all_entries() {
        Ok(entries) => {
            for e in &entries {
                println!("{}", e.name);
            }
            let _ = quiet;
            ExitCode::SUCCESS
        }
        Err(e) => {
            if !quiet {
                eprintln!("cpio: {e}");
            }
            ExitCode::from(1)
        }
    }
}
