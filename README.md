# SigmaOS-cpio

cpio(1)-compatible archive tool: create, extract, list, and copy-pass
files across the newc, crc, odc, bin, tar, ustar, hpodc, and hpbin
formats — a faithful port of GNU cpio 2.15 behaviour.

- **Category:** System Utilities
- **Engine:** cpio
- **Tier:** 2
- **Language:** Rust
- **Provides:** `cpio`, `sigmaos-cpio`

Part of the [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS)
multi-repository component ecosystem.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Usage

```sh
cpio -o -H newc -O archive.cpio          # create (names on stdin)
cpio -i -F archive.cpio                  # extract
cpio -it -F archive.cpio                 # list table of contents
cpio -p -d DIR < names.txt               # copy-pass
```

### Modes

- `-o, --create` — write an archive (copy-out)
- `-i, --extract` — read an archive (copy-in)
- `-p, --pass-through` — copy files between directories
- `-t, --list` — print a table of contents

### Formats (`-H`/`--format`)

`newc` (default), `crc`, `odc`, `bin`, `tar`, `ustar`, `hpodc`, `hpbin`.
Reading auto-detects the format when `-H` is not given.

### Notable options

- Patterns: operands, `-E FILE`, `-f` nonmatching
- `-r` interactive/batch rename, `-R` owner spec, `-W` warnings
- `-S` sparse handling, `-a` device-independent, `--only-verify-crc`
- `-0` NUL-separated name list, `-L` dereference symlinks
- `-D` change directory, `-B`/`-C`/`--block-size` I/O sizing
- `-F`/`-I`/`-O` archive file (incl. `USER@HOST:` remote forms),
  `--rsh-command`, `-M` end-of-volume message
- `--no-absolute-filenames`, `--force-local`, `--null`, `-n` numeric ids

## Fidelity

Behaviour is verified byte-identical against the reference `cpio`
(GNU cpio 2.15): archive bytes, listings, diagnostics, and exit codes
across the full option surface, exercised by differential tests.

## Contract

This component declares its interface in `COMPONENT.toml`:

- `provides` — capabilities other components may depend on
- `depends_on` — component names this component requires

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

## What's next

- Declared next milestone: Remote tape (-I/-O/-F host:file) via rsh plumbing hardening
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
