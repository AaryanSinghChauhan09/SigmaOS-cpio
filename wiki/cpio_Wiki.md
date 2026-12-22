# SigmaOS-cpio Component Wiki

cpio(1)-compatible archive tool: create/extract/list/copy-pass across newc/crc/odc/bin/tar/ustar/hpodc/hpbin formats

## Overview

SigmaOS-cpio is a SigmaOS component. **Language:** rust · **Tier:** 2 · **Stability:** beta

**Provides:** `cpio`, `sigmaos-cpio`

**Depends on:** (none)

**License:** GPL-3.0-or-later · **Maturity:** Implemented

**Test evidence:** cargo test 15/15; differential-verified byte-identical vs GNU cpio 2.15 across all 8 formats, create/extract/list/copy-pass, hardlinks, defers, rename, patterns, sparse, device-independent, only-verify-crc, tape reel-switch paths

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** Remote tape (-I/-O/-F host:file) via rsh plumbing hardening

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
