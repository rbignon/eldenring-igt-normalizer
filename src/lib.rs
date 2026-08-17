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
