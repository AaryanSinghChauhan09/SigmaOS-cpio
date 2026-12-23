# AGENTS.md — SigmaOS-cpio

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Single `main` branch; feature branches only for work needing tests.
- Tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.

## Component notes

- Faithful port of GNU cpio 2.15: copy-out (`-o`), copy-in (`-i`),
  copy-pass (`-p`), list (`-t`) across all 8 formats — newc, crc,
  odc, bin, tar, ustar, hpodc, hpbin — with autodetect on read.
- Full option surface: patterns (`-E`, operands, `-f` nonmatching),
  `-r` rename (tty + batch file), `-R` owner specs, `-W` warnings,
  sparse (`-S`), device-independent (`-a`), only-verify-crc, `--null`,
  `-D` directory, `-B`/`-C`/`--block-size`, `-M` media messages,
  `--rsh-command`/`USER@HOST:` remote forms, hardlink deferrals,
  delayed setstat, symlink placeholders, inode renumbering.
- `src/lib.rs` is the engine (tape-buffered I/O, format readers/
  writers, copy drivers); `src/main.rs` is the CLI with an argp-style
  parser matching GNU argp semantics (exit 64 on parse errors).
- libc-dependent semantics (statx fd probing, ctime_r, chown/mknod/
  utimensat, user/group lookup) are isolated in `src/ffi.rs` — the
  only module containing `unsafe`.
- Fidelity target: byte-identical observable behaviour vs the
  reference `cpio` (verified by differential testing on synthetic
  corpora: archives, listings, diagnostics, exit codes).
- errno note: `std::fs` metadata failures poison errno via the statx
  probe; capture `raw_os_error()` at the failure site and pass it to
  `ffi::set_errno_override` before `ffi::errno()` reads.

## Repository Skill

- Read `.agents/skills/sigmaos-cpio-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
