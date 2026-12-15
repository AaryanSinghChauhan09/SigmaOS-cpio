# SigmaOS-cpio — Current Working & Connection Status

## Component

- **Name:** SigmaOS-cpio
- **Description:** cpio(1)-compatible newc-format archive reader and writer
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` engine + `src/main.rs` CLI + `src/ffi.rs` libc shim), faithful port of GNU cpio 2.15 — no stubs.
- Formats: newc, crc, odc, bin, tar, ustar, hpodc, hpbin (create/extract/list/copy-pass, autodetect on read).
- Fidelity: differential-verified byte-identical vs reference `cpio` across the full option surface.
- Verification gates: `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo fmt --check`.
- Tests: 15 AAA-pattern integration tests under `tests/` (unit helpers + CLI round-trips).

## Contract

- Provides:  component
- Depends on:  
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set (build/test gates, no-unsafe, AAA tests,
GPL-3.0-or-later, SigmaOS identity, no upstream references, fail-fast, secure defaults).
