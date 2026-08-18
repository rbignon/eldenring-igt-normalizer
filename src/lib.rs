//! IgtNormalizer: a standalone DLL that normalizes Elden Ring's in-game timer
//! (IGT) for hardware fairness. A fractional-millisecond accumulator makes the
//! per-frame IGT increment framerate-independent, and the increment is forced
//! to zero while a blackscreen loading fade covers the screen. See `README.md`.
//!
//! The cross-platform pattern matching lives in [`aob`], the timer arithmetic
//! and the freeze decision in [`igt_fix`]; all Win32 work (the `DllMain`, the
//! module scan, the ilhook install) is `#[cfg(windows)]`.

// The crate is named after the DLL it produces (`IgtNormalizer.dll`), which
// trips the snake-case crate-name lint.
#![allow(non_snake_case)]

pub mod aob;
pub mod igt_fix;

#[cfg(windows)]
mod hook;

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::fs::{File, OpenOptions};
#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use std::path::{Path, PathBuf};

#[cfg(windows)]
use windows::Win32::Foundation::{HINSTANCE, HMODULE};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
#[cfg(windows)]
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;

#[cfg(windows)]
use crate::hook::{FreezeOutcome, HookOutcome, InstallOutcome};

/// Directory containing this DLL, resolved from its own module handle.
#[cfg(windows)]
fn dll_directory(hmodule: HINSTANCE) -> Option<PathBuf> {
    let mut buffer = [0u16; 260];
    let len = unsafe { GetModuleFileNameW(Some(HMODULE(hmodule.0)), &mut buffer) } as usize;
    if len == 0 || len >= buffer.len() {
        return None;
    }
    let path = String::from_utf16_lossy(&buffer[..len]);
    PathBuf::from(path).parent().map(|p| p.to_path_buf())
}

/// One-line, human-readable description of the truncation-fix outcome.
#[cfg(windows)]
fn describe_hook(outcome: &HookOutcome) -> String {
    match outcome {
        HookOutcome::Installed { addr } => {
            format!("truncation fix installed (IGT increment hooked at 0x{addr:X})")
        }
        HookOutcome::NotFound => {
            "increment-IGT pattern not found (game patch, or another IGT tool changed the site); \
             truncation fix disabled"
                .to_string()
        }
        HookOutcome::Ambiguous => {
            "increment-IGT pattern matched more than once; refusing to hook for safety".to_string()
        }
        HookOutcome::ModuleInfoFailed => {
            "could not query the eldenring.exe module; running unpatched".to_string()
        }
        HookOutcome::HookFailed(e) => {
            format!("hook install failed ({e}); truncation fix disabled")
        }
        HookOutcome::YieldedAtStartup => {
            "SoulSplitter (soulmods) already present; yielding, its IGT correction is the single \
             source and IgtNormalizer does not hook"
                .to_string()
        }
    }
}

/// One-line, human-readable description of the blackscreen-freeze outcome.
#[cfg(windows)]
fn describe_freeze(outcome: &FreezeOutcome) -> String {
    match outcome {
        FreezeOutcome::Armed { slot } => {
            format!("blackscreen freeze armed (CSMenuManImp slot at 0x{slot:X})")
        }
        FreezeOutcome::NotFound => {
            "CSMenuManImp locator not found or unresolvable (game patch?); blackscreen freeze \
             disabled, truncation fix unaffected"
                .to_string()
        }
        FreezeOutcome::Ambiguous => {
            "CSMenuManImp locator matched more than once; blackscreen freeze disabled for safety"
                .to_string()
        }
        FreezeOutcome::VersionTooOld { major, minor } => format!(
            "game file version {major}.{minor} predates the 2.2 layout; blackscreen freeze \
             disabled, truncation fix unaffected"
        ),
        FreezeOutcome::VersionUnreadable => {
            "could not read the game's file version; blackscreen freeze disabled".to_string()
        }
        FreezeOutcome::ModuleInfoFailed => {
            "could not query the eldenring.exe module; blackscreen freeze disabled".to_string()
        }
        FreezeOutcome::YieldedAtStartup => {
            "blackscreen freeze not armed; yielding to SoulSplitter (soulmods) present at startup"
                .to_string()
        }
    }
}

/// Append one line to the log next to the DLL, best-effort. Used by the yield
/// watchdog, which fires after the startup log is already written.
#[cfg(windows)]
fn append_log(path: &Path, line: &str) {
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{line}");
    }
}

/// Write the startup outcome to `IgtNormalizer.log` next to the DLL,
/// truncating any previous run. Best-effort: I/O errors are ignored (the
/// install outcome is unaffected by whether the log was written).
#[cfg(windows)]
fn write_log(hmodule: HINSTANCE, outcome: &InstallOutcome) {
    let Some(dir) = dll_directory(hmodule) else {
        return;
    };
    let Ok(mut file) = File::create(dir.join("IgtNormalizer.log")) else {
        return;
    };
    let _ = writeln!(file, "IgtNormalizer loaded.");
    let _ = writeln!(file, "{}", describe_hook(&outcome.hook));
    let _ = writeln!(file, "{}", describe_freeze(&outcome.freeze));
}

/// Worker body: install the hook, log the outcome, then (if we hooked) run the
/// yield watchdog for the process lifetime so a later-injected IGT tool
/// (SoulSplitter's soulmods) makes us step aside. Runs on a spawned thread so
/// no scan or file I/O happens under the Windows loader lock.
#[cfg(windows)]
fn run(hmodule: HINSTANCE) {
    let outcome = hook::install();
    write_log(hmodule, &outcome);
    if let HookOutcome::Installed { addr } = outcome.hook {
        let log_path = dll_directory(hmodule).map(|dir| dir.join("IgtNormalizer.log"));
        // Blocks for the process lifetime; this worker thread has nothing left
        // to do, so run it here instead of spawning another.
        hook::watch_and_yield(addr, |line| {
            if let Some(path) = &log_path {
                append_log(path, line);
            }
        });
    }
}

/// DLL entry point. On process attach, spawn the worker thread and return
/// immediately; never do real work under the loader lock.
///
/// # Safety
/// Standard `DllMain` contract; invoked by the Windows loader.
#[cfg(windows)]
#[no_mangle]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "system" fn DllMain(
    hmodule: HINSTANCE,
    reason: u32,
    _reserved: *mut c_void,
) -> bool {
    if reason == DLL_PROCESS_ATTACH {
        // HINSTANCE wraps a raw pointer and is not Send; round-trip through
        // usize to move it into the spawned thread.
        let hmodule_addr = hmodule.0 as usize;
        std::thread::spawn(move || {
            let hmodule = HINSTANCE(hmodule_addr as *mut c_void);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(hmodule)));
        });
    }
    true
}
