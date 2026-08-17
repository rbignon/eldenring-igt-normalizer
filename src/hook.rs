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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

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

/// Scan the image, arm the freeze, and install the hook. Side-effecting; runs
/// once via [`OUTCOME`].
fn compute_install() -> InstallOutcome {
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
