//! Windows-only: locate the IGT-increment site and the CSMenuManImp static
//! slot in the live `eldenring.exe` image, then install the ilhook `JmpBack`
//! hook whose callback rewrites each frame's IGT increment. The pure pattern
//! matching lives in [`crate::aob`], the arithmetic and the freeze decision
//! in [`crate::igt_fix`].
//!
//! Failure policy is degrade-and-continue, reported through [`InstallOutcome`]
//! (the entry layer logs it): a missing increment pattern disables the whole
//! correction; a missing CSMenuManImp or a pre-2.2 game only disables the
//! blackscreen freeze.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ilhook::x64::{CallbackOption, HookFlags, HookType, Hooker, Registers};
use windows::core::{w, PCWSTR};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
use windows::Win32::System::ProcessStatus::{GetModuleInformation, MODULEINFO};
use windows::Win32::System::Threading::GetCurrentProcess;

use crate::aob::{
    executable_section_ranges, find_unique_in_regions, resolve_rip_relative,
    CS_MENU_MAN_IMP_DISP_OFF, CS_MENU_MAN_IMP_INSTR_LEN, CS_MENU_MAN_IMP_PATTERN,
    INCREMENT_IGT_PATTERN,
};
use crate::igt_fix::{blackscreen_active, IgtFix, BLACKSCREEN_FLAGS_OFFSET, SCREEN_STATE_OFFSET};

/// Truncation-fix half of an install attempt. Carries no I/O; the entry layer
/// turns it into log lines.
#[derive(Debug, Clone)]
pub enum HookOutcome {
    /// The increment site was hooked at `addr`.
    Installed { addr: usize },
    /// Pattern not found: game patch, or the site's bytes changed.
    NotFound,
    /// Pattern matched more than once (another IGT tool may have detoured
    /// nearby bytes); refused to hook for safety.
    Ambiguous,
    /// Could not query the `eldenring.exe` module.
    ModuleInfoFailed,
    /// ilhook failed to install; carries the formatted error.
    HookFailed(String),
    /// Another IGT tool (SoulSplitter's soulmods) was already loaded when we
    /// started, so we did not hook: its correction is the single source. This
    /// covers the reverse of the usual order (LiveSplit connected before the
    /// game loaded); the runtime watchdog covers the usual order.
    YieldedAtStartup,
}

/// Blackscreen-freeze half of an install attempt.
#[derive(Debug, Clone)]
pub enum FreezeOutcome {
    /// CSMenuManImp slot resolved at `slot`; the callback freezes fades.
    Armed { slot: usize },
    /// Locator pattern not found, or its displacement was unresolvable.
    NotFound,
    /// Locator pattern matched more than once; freeze disabled for safety.
    Ambiguous,
    /// Game file version predates the 2.2 CSMenuManImp layout.
    VersionTooOld { major: u16, minor: u16 },
    /// The exe's VERSIONINFO resource could not be read.
    VersionUnreadable,
    /// Could not query the `eldenring.exe` module.
    ModuleInfoFailed,
    /// Not armed because another IGT tool (soulmods) was present at startup;
    /// the callback that drives the freeze is never installed in that case.
    YieldedAtStartup,
}

/// Result of one full install attempt: the two corrections degrade
/// independently.
#[derive(Debug, Clone)]
pub struct InstallOutcome {
    pub hook: HookOutcome,
    pub freeze: FreezeOutcome,
}

/// Computed once per process; repeated [`install`] calls return the cached
/// outcome and never scan or hook twice.
static OUTCOME: OnceLock<InstallOutcome> = OnceLock::new();

/// Address of the static CSMenuManImp pointer slot inside `eldenring.exe`,
/// or 0 while the freeze is disarmed. Written by the installer thread before
/// the hook exists; the address value itself is the only data published, so
/// relaxed ordering suffices.
static FREEZE_SLOT: AtomicUsize = AtomicUsize::new(0);

/// Fractional-millisecond accumulator. Shared with nothing but the hook
/// callback: an uncontended lock, once per game frame.
static IGT_FIX: Mutex<IgtFix> = Mutex::new(IgtFix::new());

/// Set while another IGT tool's detour is stacked on our hook site (see
/// [`watch_and_yield`]). While set, the callback passes through so the other
/// tool's correction, not ours, writes the timer. The watchdog tracks it
/// dynamically, so removing that tool clears the flag and resumes ours.
static YIELD: AtomicBool = AtomicBool::new(false);

/// Width of the detour region ilhook patches: `Hooker`'s `jmp_inst_size` is
/// always 14 (a `JmpBack` writes either a 5-byte `E9 rel32` when the
/// trampoline is within +/-2GB, or a 14-byte `FF 25 <abs64>` otherwise). We
/// capture the whole 14-byte region so the signature also distinguishes two
/// `FF 25` detours, whose first 5 bytes are identical and differ only in the
/// absolute address that follows.
const DETOUR_SIG_LEN: usize = 14;

/// The bytes of the detour we wrote at the hook site, captured right after
/// installing. The watchdog compares the live site against this to tell when
/// another tool has stacked its own detour on top of ours.
static DETOUR_SIG: Mutex<[u8; DETOUR_SIG_LEN]> = Mutex::new([0u8; DETOUR_SIG_LEN]);

/// True if SoulSplitter's `soulmods.dll` is already loaded in this process.
/// Used to yield at startup when LiveSplit connected before the game loaded
/// (the reverse of the usual order); the runtime watchdog covers the usual
/// order, where soulmods arrives later.
fn soulmods_present() -> bool {
    // GetModuleHandleW takes no reference on the module; a non-null handle
    // just means it is currently mapped into the process.
    unsafe { GetModuleHandleW(w!("soulmods.dll")).is_ok() }
}

/// Base address and image size of the main module (`eldenring.exe`), or
/// `None` if querying the module info fails.
fn module_base_and_size() -> Option<(usize, usize)> {
    unsafe {
        // Passing None returns a handle to the executable that loaded this
        // DLL, i.e. eldenring.exe.
        let module = GetModuleHandleW(None).ok()?;
        let mut info = MODULEINFO::default();
        if GetModuleInformation(
            GetCurrentProcess(),
            module,
            &mut info,
            std::mem::size_of::<MODULEINFO>() as u32,
        )
        .is_err()
        {
            return None;
        }
        if info.SizeOfImage == 0 {
            return None;
        }
        Some((info.lpBaseOfDll as usize, info.SizeOfImage as usize))
    }
}

/// The main module's file version `(major, minor)` from its VERSIONINFO
/// resource. Elden Ring's exe file version 2.2.0 corresponds to app version
/// 1.12.0 (the DLC layout); libeldenring reads the same field.
fn exe_file_version() -> Option<(u16, u16)> {
    unsafe {
        let mut path = [0u16; 260];
        // None = the main module's path, not this DLL's.
        let len = GetModuleFileNameW(None, &mut path) as usize;
        if len == 0 || len >= path.len() {
            return None;
        }
        let pcw = PCWSTR(path.as_ptr());
        let size = GetFileVersionInfoSizeW(pcw, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(pcw, None, size, data.as_mut_ptr() as *mut c_void).ok()?;
        let mut info: *mut VS_FIXEDFILEINFO = std::ptr::null_mut();
        let mut info_len = 0u32;
        if !VerQueryValueW(
            data.as_ptr() as *const c_void,
            w!("\\"),
            &mut info as *mut *mut VS_FIXEDFILEINFO as *mut *mut c_void,
            &mut info_len,
        )
        .as_bool()
        {
            return None;
        }
        if info.is_null() || (info_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let ms = (*info).dwFileVersionMS;
        Some(((ms >> 16) as u16, (ms & 0xFFFF) as u16))
    }
}

/// Resolve the CSMenuManImp static slot and publish it for the callback.
/// Runs before the hook is installed, so the callback never observes a
/// partially initialized freeze.
fn arm_freeze(mem: &[u8], regions: &[(usize, usize)], base: usize) -> FreezeOutcome {
    let (major, minor) = match exe_file_version() {
        Some(v) => v,
        None => return FreezeOutcome::VersionUnreadable,
    };
    // Open-ended gate: a future patch must not silently disable the freeze.
    // If a patch moves the field, the callback reads garbage, but the freeze
    // only fires on `state == 0` plus three exact fade bits, so the worst
    // case is a rare transient false freeze (see README).
    if (major, minor) < (2, 2) {
        return FreezeOutcome::VersionTooOld { major, minor };
    }
    let off = match find_unique_in_regions(mem, regions, CS_MENU_MAN_IMP_PATTERN) {
        Ok(off) => off,
        Err(0) => return FreezeOutcome::NotFound,
        Err(_) => return FreezeOutcome::Ambiguous,
    };
    let Some(slot_rva) = resolve_rip_relative(
        mem,
        off,
        CS_MENU_MAN_IMP_DISP_OFF,
        CS_MENU_MAN_IMP_INSTR_LEN,
    ) else {
        return FreezeOutcome::NotFound;
    };
    let slot = base + slot_rva;
    FREEZE_SLOT.store(slot, Ordering::Relaxed);
    FreezeOutcome::Armed { slot }
}

/// Locate the increment site and install the hook.
fn install_hook(mem: &[u8], regions: &[(usize, usize)], base: usize) -> HookOutcome {
    let off = match find_unique_in_regions(mem, regions, INCREMENT_IGT_PATTERN) {
        Ok(off) => off,
        Err(0) => return HookOutcome::NotFound,
        Err(_) => return HookOutcome::Ambiguous,
    };
    let hook_addr = base + off + INCREMENT_IGT_PATTERN.len();
    // SAFETY: hook_addr is an instruction boundary inside the scanned image
    // (the pattern ends exactly on the mulss); ilhook writes the detour with
    // the mechanics SoulSplitter's soulmods has used for years.
    let result = unsafe {
        Hooker::new(
            hook_addr,
            HookType::JmpBack(increment_igt),
            CallbackOption::None,
            0,
            HookFlags::empty(),
        )
        .hook()
    };
    match result {
        Ok(hook) => {
            // Never unhooked: dropping the HookPoint would unpatch the site
            // while the game may be executing it.
            std::mem::forget(hook);
            // Record the detour ilhook just wrote, so the watchdog can detect
            // when another IGT tool stacks its own detour here (a different
            // rel32, or a different FF 25 absolute address). Captured
            // synchronously before the watchdog starts. A tool stacking in the
            // sub-microsecond window between hook() returning and this read
            // would poison the baseline, but that needs another tool to inject
            // and complete its own scan-and-hook inside that gap, which is not
            // a realistic race.
            // SAFETY: hook_addr is inside the mapped, now-patched image; this
            // reads DETOUR_SIG_LEN bytes of mapped .text (align 1). Volatile
            // because these bytes can be rewritten by another tool outside the
            // abstract machine.
            let sig = unsafe { std::ptr::read_volatile(hook_addr as *const [u8; DETOUR_SIG_LEN]) };
            if let Ok(mut slot) = DETOUR_SIG.lock() {
                *slot = sig;
            }
            HookOutcome::Installed { addr: hook_addr }
        }
        Err(e) => HookOutcome::HookFailed(format!("{e:?}")),
    }
}

/// JmpBack callback: runs on the game's frame thread at the hook site, once
/// per frame. Keep it allocation-free and branch-light.
///
/// At the hook site xmm0 holds the raw frame delta in seconds and xmm1 the
/// scaled value the game is about to truncate into the timer.
unsafe extern "win64" fn increment_igt(registers: *mut Registers, _: usize) {
    // Another IGT tool's detour is stacked on our site (see `watch_and_yield`):
    // pass through, leaving xmm1 as that tool's callback already set it, so its
    // correction is the single source of truth this frame.
    if YIELD.load(Ordering::Relaxed) {
        return;
    }
    let slot = FREEZE_SLOT.load(Ordering::Relaxed);
    if slot != 0 {
        // SAFETY: slot points into eldenring.exe's data section, mapped for
        // the process lifetime; the instance pointer it holds is null until
        // the game creates CSMenuManImp. The two field reads below rely on the same
        // invariant: once inst is non-null it points at the live CSMenuManImp singleton
        // whose SCREEN_STATE_OFFSET and BLACKSCREEN_FLAGS_OFFSET fields are valid for
        // the version-gated layout.
        let inst = *(slot as *const usize);
        if inst != 0 {
            let state = *((inst + SCREEN_STATE_OFFSET) as *const i32);
            let flags = *((inst + BLACKSCREEN_FLAGS_OFFSET) as *const i32);
            if blackscreen_active(state, flags) {
                // Freeze: the game adds 0 ms this frame. The accumulator is
                // deliberately not fed: banking real-time fractions while
                // the timer is held would leak milliseconds after the fade.
                (*registers).xmm1 = f32::to_bits(0.0) as u128;
                return;
            }
        }
    }
    let frame_delta_secs = f32::from_bits((*registers).xmm0 as u32);
    // A poisoned lock is unreachable (the arithmetic cannot panic), but never
    // risk a panic on the game's frame thread: on Err, leave the vanilla
    // increment untouched for this frame.
    if let Ok(mut fix) = IGT_FIX.lock() {
        (*registers).xmm1 = f32::to_bits(fix.corrected_delta_ms(frame_delta_secs)) as u128;
    }
}

/// Watchdog loop: after our hook is installed, another IGT tool (typically
/// SoulSplitter's soulmods, injected when LiveSplit connects) can stack its
/// own detour on the same site. We cannot safely unhook from under it, but we
/// can step aside: while the bytes at the site differ from the detour we
/// wrote, [`YIELD`] is set and the callback passes through, so that tool's
/// correction is the single source of truth. It is self-healing: if the tool
/// is later removed and our detour is restored, the flag clears and our
/// correction resumes.
///
/// `log` is invoked (with no per-frame frequency; only on state changes) so a
/// reader of the log can tell what happened: once when `soulmods.dll` is first
/// seen loaded, and on every yield/resume transition. That is the difference
/// between "SoulSplitter connected but did not hook" and "SoulSplitter never
/// injected" (e.g. a reader-only LiveSplit setup, where nothing stacks and our
/// correction stays active). Never returns; the entry layer runs it on a
/// dedicated low-rate polling thread.
pub fn watch_and_yield<F: Fn(&str)>(addr: usize, log: F) {
    let baseline = DETOUR_SIG
        .lock()
        .map(|g| *g)
        .unwrap_or([0u8; DETOUR_SIG_LEN]);
    let mut prev_stacked = false;
    let mut soulmods_logged = false;
    loop {
        // Diagnostic, separate from the yield decision: note when soulmods
        // first appears, so the log distinguishes "connected but did not stack"
        // from "never connected".
        if !soulmods_logged && soulmods_present() {
            log("SoulSplitter (soulmods.dll) detected in the game process");
            soulmods_logged = true;
        }
        // SAFETY: addr is our hook site inside the mapped image; this reads
        // DETOUR_SIG_LEN bytes of mapped executable memory (align 1). Volatile
        // because another tool can rewrite these bytes outside the abstract
        // machine; a torn read mid-install just resolves on the next poll.
        let current = unsafe { std::ptr::read_volatile(addr as *const [u8; DETOUR_SIG_LEN]) };
        let stacked = current != baseline;
        YIELD.store(stacked, Ordering::Relaxed);
        if stacked != prev_stacked {
            log(if stacked {
                "another IGT hook stacked on the site; yielding to it until it is gone"
            } else {
                "hook site restored to ours; resuming IGT correction"
            });
            prev_stacked = stacked;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Scan the image, arm the freeze, and install the hook. Side-effecting; runs
/// once via [`OUTCOME`].
fn compute_install() -> InstallOutcome {
    // If SoulSplitter's soulmods is already loaded, it corrects IGT at the
    // same site; do not stack a second hook on it. The runtime watchdog
    // handles the usual order, where soulmods arrives after us. Trusting
    // presence => correction: in the rare case soulmods is loaded but has not
    // hooked (its own scan failed), nobody corrects and the watchdog cannot
    // rescue us (it only runs once we install); acceptable given soulmods
    // unwraps its hook and this ordering is itself uncommon.
    if soulmods_present() {
        return InstallOutcome {
            hook: HookOutcome::YieldedAtStartup,
            freeze: FreezeOutcome::YieldedAtStartup,
        };
    }
    let Some((base, size)) = module_base_and_size() else {
        return InstallOutcome {
            hook: HookOutcome::ModuleInfoFailed,
            freeze: FreezeOutcome::ModuleInfoFailed,
        };
    };
    // SAFETY: base/size come from GetModuleInformation; the OS keeps the
    // image mapped for the process lifetime, so the range is valid for reads.
    // Although the slice spans the whole SizeOfImage (including mutable sections),
    // the scan restricts itself to executable_section_ranges (immutable .text),
    // so the bytes actually read are confined to code that does not change at runtime.
    let mem = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
    // Scan only executable sections (avoids stray pattern hits in data). If
    // the PE headers do not parse, fall back to the whole image so we never
    // regress to "cannot find it".
    let mut regions = executable_section_ranges(mem);
    if regions.is_empty() {
        regions.push((0, size));
    }
    let freeze = arm_freeze(mem, &regions, base);
    let hook = install_hook(mem, &regions, base);
    InstallOutcome { hook, freeze }
}

/// Apply the IGT normalization. Idempotent: the work runs at most once per
/// process; later calls return the same outcome.
pub fn install() -> InstallOutcome {
    OUTCOME.get_or_init(compute_install).clone()
}
