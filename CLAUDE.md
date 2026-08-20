# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`IgtNormalizer.dll`: a Rust `cdylib` that a DLL mod loader injects into Elden Ring. It hooks the game's IGT-increment instruction to (1) carry the fractional millisecond the game truncates every frame and (2) add 0 ms while a blackscreen fade is active, so in-game time is comparable across hardware. It is a port of SoulSplitter's IGT handling (GPLv3) released under AGPL-3.0. No config, no UI, one log file. The README is the user-facing document (biases, install, log-line table, attribution); keep it accurate when behavior or log strings change.

## Commands

The dev host is Linux; the only real target is Windows. Everything Win32 is behind `#[cfg(windows)]`, so plain Linux commands compile and test only `aob.rs` and `igt_fix.rs`.

| Goal | Command |
| --- | --- |
| Unit tests (pure logic, any OS) | `cargo test --lib --locked` |
| One test / one module | `cargo test --lib igt_fix::tests::locked_60fps_gains_nothing` / `cargo test --lib aob::` |
| Lint exactly as CI's Linux job does | `cargo fmt --check && cargo clippy --lib --all-targets --locked -- -D warnings` |
| Type-check and lint the Windows half from Linux | `cargo xwin clippy --target x86_64-pc-windows-msvc --lib --all-targets --locked -- -D warnings` |
| Cross-build the DLL from Linux | `cargo xwin build --target x86_64-pc-windows-msvc --lib --release --locked` (output: `target/x86_64-pc-windows-msvc/release/IgtNormalizer.dll`) |
| Native Windows build (what CI and releases use) | `cargo build --lib --release --locked` |
| Validate the AOBs after a game patch | `uv run tools/verify_igt_patterns.py path/to/eldenring_dump.exe` (needs an unpacked dump; the retail exe on disk is protected) |

`cargo-xwin` and `llvm-rc` are installed here (`build.rs` needs `llvm-rc` to embed resources when cross-compiling). Any change touching `hook.rs` or the `cfg(windows)` part of `lib.rs` is not verified until the xwin clippy passes: Linux clippy never compiles that code, and CI's Windows job is the only other check.

## Architecture

Four source files, split by platform dependence. The split is the design: pure logic is testable anywhere, and the unsafe Win32 layer stays thin.

- `src/aob.rs` (cross-platform, unit-tested): wildcard byte-pattern matching (`find_unique*` returns `Err(0)` for no match, `Err(2)` for ambiguous), PE section-table parsing to restrict scans to executable sections, RIP-relative operand resolution, and the two signatures: `INCREMENT_IGT_PATTERN` (ends exactly on the `mulss`, so the hook site is `match + len`) and `CS_MENU_MAN_IMP_PATTERN` with `CS_MENU_MAN_IMP_DISP_OFF` / `CS_MENU_MAN_IMP_INSTR_LEN`.
- `src/igt_fix.rs` (cross-platform, unit-tested): the `IgtFix` fractional-millisecond accumulator (`corrected_delta_ms`; `new` must stay `const fn` because `hook.rs` holds one in a `static Mutex`), the `blackscreen_active` predicate, and the CSMenuManImp field offsets (`SCREEN_STATE_OFFSET = 0x730` is the exe 2.2+ / app 1.12+ layout; `BLACKSCREEN_FLAGS_OFFSET = 0x18`).
- `src/hook.rs` (`cfg(windows)`, no unit tests): scans `eldenring.exe`, version-gates the freeze, installs the ilhook `JmpBack` hook, owns the per-frame callback `increment_igt`, and runs the `watch_and_yield` watchdog. State lives in a few statics (`OUTCOME` OnceLock, `FREEZE_SLOT`, `IGT_FIX` Mutex, `YIELD`, `DETOUR_SIG`). `DETOUR_SIG_LEN = 14` is tied to ilhook's `jmp_inst_size`; re-check it when bumping ilhook.
- `src/lib.rs`: `DllMain` spawns one thread and returns. The thread runs `hook::install()`, writes `IgtNormalizer.log` next to the DLL (`describe_hook` / `describe_freeze` turn the outcome enums into lines), then, only if the hook installed, blocks in the watchdog for the process lifetime; on every other outcome the thread exits.

Startup flow: soulmods.dll already loaded? Yield entirely. Otherwise: module base/size, executable section ranges (fallback: whole image), `arm_freeze` (file version >= 2.2, locate and resolve the slot), `install_hook` (unique match, ilhook, capture the detour bytes), log. `arm_freeze` runs before `install_hook` on purpose, so the callback never observes a half-initialized `FREEZE_SLOT`. Once hooked, the watchdog polls the hook site every 2 s and sets `YIELD` while the bytes differ from the detour we wrote. Because the watchdog exists only after we hooked, a startup yield is never revisited (see the `compute_install` comment).

## Invariants to preserve

- **Degrade, never block the game.** Every failure is a variant of `HookOutcome` / `FreezeOutcome`, and the two corrections degrade independently (a missing CSMenuManImp only disables the freeze). Adding a failure mode means: a new variant, a new `describe_*` arm in `lib.rs`, and a new row in the README's log-line table, which documents both the `describe_*` strings and the watchdog's `log(...)` strings in `hook.rs`.
- **The freeze's version gate is open-ended upward on purpose.** A future game patch keeps the freeze armed; the freeze condition (exact screen state plus three exact flag bits) makes a false freeze rare and transient, which is the accepted cost. Do not add an upper bound or an exact-version match.
- **The hook is never removed.** `install_hook` `mem::forget`s the `HookPoint`. Coexistence with other IGT tools (SoulSplitter's soulmods) is done by bypass (`YIELD`), never by unhooking: a site the game may be executing, or that another tool has stacked on, cannot be safely restored.
- **The callback runs on the game's frame thread, once per frame.** No allocation, no panic path; if `IGT_FIX.lock()` fails, leave the vanilla increment for that frame. The accumulator is deliberately not fed during a freeze.
- **Nothing under the loader lock.** `DllMain` only spawns; all scanning and file I/O happens on the worker thread inside `catch_unwind`.
- **Refuse ambiguity.** Both scans require exactly one match across executable sections; two matches disable the feature instead of guessing.
- **Patterns are SoulSplitter's.** `tools/verify_igt_patterns.py` duplicates both patterns and must stay byte-identical to `src/aob.rs`; its `KNOWN_CS_MENU_MAN_IMP` table comes from libeldenring's `codegen/base_addresses.rs`. When a game patch breaks a pattern, check SoulSplitter first (`SoulMemory/EldenRing/EldenRing.cs` for the locator, `soulmods/src/games/x64/eldenring.rs` for the increment site).
- **Pure logic gets unit tests; Win32 code gets the CI smoke test.** New arithmetic or matching belongs in `aob.rs` / `igt_fix.rs` with tests. `hook.rs` is only exercised by CI loading the DLL into PowerShell and checking that the log file appears.
- **Each Win32 API needs its `windows` crate feature** listed under `[target.'cfg(windows)'.dependencies.windows]` in `Cargo.toml`; a missing one only shows up in the xwin or Windows build.

## Packaging and release

- `build.rs` embeds VERSIONINFO and an assembly manifest from `Cargo.toml` fields. It asserts `authors` is non-empty (it becomes `CompanyName`); CI's empty-`CompanyName` check is the sentinel that resources were embedded at all, so a "VERSIONINFO is missing" CI failure points at the resource path (`rc.exe` / `llvm-rc`, winresource), not at `authors`. The release workflow fails if `version` does not equal the pushed `vX.Y.Z` tag: bump `Cargo.toml` before tagging.
- `[lib] name = "IgtNormalizer"` is the DLL filename; `#![allow(non_snake_case)]` in `lib.rs` exists for it.
- Never re-run a published release workflow: a rebuild produces different bytes (PE timestamp), and new hashes for a published version restart antivirus reputation. A run that failed before the publish step released nothing and is safe to re-run. Third-party actions are SHA-pinned because the release job mints provenance attestations.
