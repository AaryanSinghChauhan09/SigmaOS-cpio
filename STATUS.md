# SigmaOS-cpio — Current Working & Connection Status

## Component

- **Name:** SigmaOS-cpio
- **Description:** cpio(1)-compatible archive tool: create/extract/list/copy-pass across newc/crc/odc/bin/tar/ustar/hpodc/hpbin formats
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` engine + `src/main.rs` CLI + `src/ffi.rs` libc shim), faithful port of GNU cpio 2.15 — no stubs.
- Formats: newc, crc, odc, bin, tar, ustar, hpodc, hpbin (create/extract/list/copy-pass, autodetect on read).
- Fidelity: differential-verified byte-identical vs reference `cpio` across the full option surface.
- Verification gates: `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo fmt --check`.
- Tests: 15 AAA-pattern integration tests under `tests/` (unit helpers + CLI round-trips).

## Contract

- Provides:  `cpio`, `sigmaos-cpio`
- Depends on:  
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set (build/test gates, no-unsafe, AAA tests,
GPL-3.0-or-later, SigmaOS identity, no upstream references, fail-fast, secure defaults).

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Next milestone:** Remote tape (-I/-O/-F host:file) via rsh plumbing hardening
- **Test evidence:** cargo test 15/15; differential-verified byte-identical vs GNU cpio 2.15 across all 8 formats, create/extract/list/copy-pass, hardlinks, defers, rename, patterns, sparse, device-independent, only-verify-crc, tape reel-switch paths
- Declared next milestone: Remote tape (-I/-O/-F host:file) via rsh plumbing hardening
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
