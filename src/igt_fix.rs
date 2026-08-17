//! The IGT truncation-fix accumulator and the blackscreen-freeze decision,
//! both ported from SoulSplitter (https://github.com/FrankvdStam/SoulSplitter,
//! GPLv3; compatible with this crate's AGPL-3.0). Pure arithmetic, testable on
//! any platform; the hook that feeds it lives in `crate::hook` (Windows-only).
//!
//! Elden Ring increments its in-game timer by `frame_delta * 1000 * 0.96`
//! (IGT deliberately runs at 96% of real time) and then truncates to whole
//! milliseconds. At a locked 60 FPS the product is exactly 16.0 and nothing
//! is lost; at any other framerate the discarded fraction accumulates, so a
//! machine that cannot hold 60 FPS runs a slower timer, an advantage in
//! IGT-ranked races. This accumulator carries the fraction across frames and
//! re-injects one whole millisecond whenever it exceeds 1.0, making the
//! corrected increments framerate-independent while keeping the official
//! 0.96 scale. The unsafe hook that feeds it lives in
//! `crate::hook` (Windows-only).

/// Elden Ring's official IGT scale: the timer runs at 96% of real time.
pub const IGT_SCALE: f32 = 0.96;

pub struct IgtFix {
    /// Fractional milliseconds not yet credited to the timer.
    buffer: f32,
}

impl Default for IgtFix {
    fn default() -> Self {
        Self::new()
    }
}

impl IgtFix {
    /// `const` so the hook can own one in a `static Mutex`.
    pub const fn new() -> Self {
        Self { buffer: 0.0 }
    }

    /// One frame's corrected IGT increment. `frame_delta_secs` is the raw
    /// frame delta in seconds (the game's xmm0 value at the hook site);
    /// the return value is the whole-millisecond delta to hand back to the
    /// game, whose own truncating cast then loses nothing.
    pub fn corrected_delta_ms(&mut self, frame_delta_secs: f32) -> f32 {
        let scaled = frame_delta_secs * 1000.0 * IGT_SCALE;
        // The game casts (truncates); floor explicitly like upstream and
        // bank the remainder.
        let mut floored = scaled.floor();
        self.buffer += scaled - floored;
        if self.buffer > 1.0 {
            self.buffer -= 1.0;
            floored += 1.0;
        }
        floored
    }
}

/// CSMenuManImp screen-state value meaning "in game" (SoulSplitter's
/// `ScreenState`: 0 = InGame, 1 = Loading, 256 = MainMenu).
pub const SCREEN_STATE_IN_GAME: i32 = 0;

/// CSMenuManImp screen-state field offset on the exe 2.2+ / app 1.12+ layout.
/// The version gate in `crate::hook` keeps older builds away from this
/// offset (it was 0x718/0x728 on pre-DLC builds).
pub const SCREEN_STATE_OFFSET: usize = 0x730;

/// CSMenuManImp fade flag word offset (stable across known builds).
pub const BLACKSCREEN_FLAGS_OFFSET: usize = 0x18;

/// SoulSplitter's `IsBlackscreenActive`: an in-game screen state with the
/// fade flag word reading bit0 = 1, bit8 = 0, bit16 = 1. While this holds,
/// the game is ticking IGT behind a blackscreen fade whose length is
/// hardware-dependent, so the hook holds the timer still.
pub fn blackscreen_active(screen_state: i32, fade_flags: i32) -> bool {
    screen_state == SCREEN_STATE_IN_GAME
        && fade_flags & 0x1 == 0x1
        && fade_flags & 0x100 == 0
        && fade_flags & 0x1_0000 == 0x1_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_60fps_gains_nothing() {
        // 16.6667 * 0.96 = 16.0 exactly: the correction must not invent
        // extra milliseconds at the framerate the game is tuned for.
        let mut fix = IgtFix::new();
        let mut total = 0.0f64;
        for _ in 0..600 {
            total += fix.corrected_delta_ms(1.0 / 60.0) as f64;
        }
        assert_eq!(total, 9_600.0); // 10s of frames, scaled by 0.96
    }

    #[test]
    fn any_framerate_mix_stays_within_one_ms_of_scaled_real_time() {
        // The whole point of the port: corrected IGT tracks 0.96 x real
        // time regardless of framerate, where vanilla truncation drifts by
        // seconds per hour off 60 FPS.
        let fps_mix = [60.0f32, 58.0, 45.0, 30.0, 120.0, 59.94];
        let mut fix = IgtFix::new();
        let mut real_ms = 0.0f64;
        let mut igt_ms = 0.0f64;
        for i in 0..10_000 {
            let delta = 1.0 / fps_mix[i % fps_mix.len()];
            real_ms += (delta as f64) * 1000.0;
            igt_ms += fix.corrected_delta_ms(delta) as f64;
        }
        // Bound: at most the 1ms the buffer may still hold, plus f32
        // rounding dust across 10k frames.
        assert!(
            (igt_ms - real_ms * IGT_SCALE as f64).abs() <= 1.1,
            "drift {} ms",
            igt_ms - real_ms * IGT_SCALE as f64
        );
    }

    #[test]
    fn buffer_stays_bounded() {
        // Upstream carries on strictly-above-1.0, so after any call the
        // buffer sits in [0, 1.0]. A leak here would eventually inject
        // spurious milliseconds in bursts.
        let mut fix = IgtFix::new();
        for i in 0..1_000 {
            fix.corrected_delta_ms(1.0 / (30.0 + (i % 90) as f32));
            assert!(
                fix.buffer >= 0.0 && fix.buffer <= 1.0,
                "buffer {}",
                fix.buffer
            );
        }
    }

    #[test]
    fn corrected_delta_is_whole_and_never_negative() {
        let mut fix = IgtFix::new();
        for i in 0..1_000 {
            let d = fix.corrected_delta_ms(1.0 / (25.0 + (i % 100) as f32));
            assert!(d >= 0.0);
            assert_eq!(d, d.floor());
        }
    }

    #[test]
    fn blackscreen_requires_in_game_screen_state() {
        let fade = 0x1_0001; // bit0 + bit16 set, bit8 clear
        assert!(blackscreen_active(0, fade)); // InGame
        assert!(!blackscreen_active(1, fade)); // Loading
        assert!(!blackscreen_active(256, fade)); // MainMenu
        assert!(!blackscreen_active(-1, fade)); // garbage state
    }

    #[test]
    fn blackscreen_fade_bits_are_all_load_bearing() {
        assert!(!blackscreen_active(0, 0));
        assert!(!blackscreen_active(0, 0x1)); // bit16 missing
        assert!(!blackscreen_active(0, 0x1_0000)); // bit0 missing
        assert!(!blackscreen_active(0, 0x1_0101)); // bit8 set: not a freezable fade
        assert!(blackscreen_active(0, 0x1_0001));
        // Unrelated high bits do not disturb the decision.
        assert!(blackscreen_active(0, 0x1_0001 | 0x7000_0000));
    }
}
