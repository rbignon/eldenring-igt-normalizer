# IgtNormalizer

A standalone DLL mod for Elden Ring that normalizes the in-game timer (IGT)
so timed runs are comparable across machines: it removes the framerate
truncation bias and freezes the timer during blackscreen loading fades.

Built for community races and challenge runs ranked by IGT, where hardware
should not be part of the result.

This mod is a port of [SoulSplitter](https://github.com/FrankvdStam/SoulSplitter)'s
IGT handling (GPLv3), repackaged as a standalone Elden Ring DLL. FrankvdStam's
[IGT in Souls games explained](https://github.com/FrankvdStam/SoulSplitter/wiki/IGT-in-soulsgames-explained)
is the canonical writeup of the framerate-truncation problem corrected here;
the two sections below restate it for Elden Ring specifically. See
[Attribution and license](#attribution-and-license) for what is ported and how
the licenses fit.

## The two biases

**Framerate truncation.** Elden Ring increments its in-game timer once per
frame by `frame_delta_seconds * 1000 * 0.96` (the timer deliberately runs at
96% of real time), then truncates the result to a whole millisecond. At a
locked 60 FPS this is exact: `1/60 * 1000 * 0.96 = 16.0`, nothing is lost. At
any other framerate the fractional remainder is silently discarded every
frame; at 58 FPS about 3% of the true elapsed IGT vanishes. A machine that
cannot hold 60 FPS therefore runs a slower (favorably shorter) timer than a
machine that can, an advantage that has nothing to do with skill.

**Blackscreen fades.** IGT keeps ticking while a blackscreen fade covers the
screen (death, fast travel, fog-gate loads), and fade length is
hardware-dependent (SSD vs HDD, GPU driver). Two players who perform the
exact same in-game actions can finish with different IGT purely because one
machine loads faster.

## What the mod does

One hook, installed once at startup, inside the game's own IGT-increment
routine:

- **Truncation fix:** each frame's increment is recomputed through a
  fractional-millisecond accumulator that carries the truncated remainder to
  the next frame, so the corrected total tracks `0.96 x real time` at any
  framerate. At a locked 60 FPS the correction is a no-op.
- **Blackscreen freeze:** while an in-game blackscreen fade is active, the
  increment is forced to zero, so the timer stands still for exactly the
  fade's duration. Loading a save is unaffected (that writes the timer, it
  does not increment it).

No configuration, no UI, no files written besides one log line report.

## Install

1. Download `IgtNormalizer.dll` from the releases page.
2. Load it with a DLL mod loader such as
   [Elden Mod Loader](https://www.nexusmods.com/eldenring/mods/117) (drop the
   DLL into its `mods/` folder).
3. Launch the game (offline, EAC disabled, as with any DLL mod). Check
   `IgtNormalizer.log` next to the DLL: a healthy startup reads

   ```
   IgtNormalizer loaded.
   truncation fix installed (IGT increment hooked at 0x...)
   blackscreen freeze armed (CSMenuManImp slot at 0x...)
   ```

**Never use this online.** It patches game memory; play offline with EAC
disabled, exactly like every other DLL mod.

## Compatibility

### LiveSplit + SoulSplitter

The common Elden Ring timing setup, LiveSplit with the SoulSplitter component,
provides both of the same corrections: `soulmods.dll` (which it injects) applies
the truncation fix by hooking the exact same instruction as us, and
SoulSplitter's own component holds the game timer during blackscreen fades by
writing IGT back to memory (the same freeze, done from outside the hook). So
yielding to SoulSplitter drops nothing: a player gets both fixes either way.
IgtNormalizer detects SoulSplitter and steps aside so only one correction is
ever active, which means you can safely bundle IgtNormalizer in a seed and let
each player choose whether to run SoulSplitter:

- **SoulSplitter already running when the game starts:** IgtNormalizer sees
  `soulmods.dll` loaded and does not hook at all (log: "yielding, its IGT
  correction is the single source").
- **You connect LiveSplit later, mid-session:** IgtNormalizer is already
  hooked, but a background watchdog notices soulmods stack its detour on the
  site (within a couple of seconds) and switches our hook to pass-through, so
  soulmods becomes the single source.

Once SoulSplitter has connected, its correction stays for the rest of the game
session: soulmods is injected into the game process (not LiveSplit's) and never
unhooks, so closing LiveSplit does not remove it. IgtNormalizer therefore stays
in pass-through until you restart the game, and IGT keeps being corrected by the
still-live soulmods hook the whole time (no loss of fairness). The watchdog can
resume on its own only if the other tool actually unhooks and restores our
detour, which SoulSplitter does not do; expect no "resuming" log after merely
closing LiveSplit.

One caveat we cannot remove: soulmods physically stacks its detour on top of
ours (we cannot safely unhook while the game runs). Both compute the identical
corrected value, so the timer stays correct, but two stacked detours on one
instruction is an unsupported configuration. If you know in advance you will
always run SoulSplitter, prefer not to also load IgtNormalizer.

Do NOT load IgtNormalizer together with the SpeedFog racing mod, whose builds
embed this same correction with no mutual detection.

Pure reading tools (LiveSplit with an autosplitter that only reads memory, hunt
counters) are unaffected; they simply read the normalized timer.

## When something is off (log lines)

Every failure degrades gracefully rather than blocking the game:

| Log line | Meaning | Effect |
| --- | --- | --- |
| `increment-IGT pattern not found ...` | Game patch changed the site, or another IGT tool already modified it | Vanilla (lossy) IGT; the game runs unmodified |
| `increment-IGT pattern matched more than once ...` | Ambiguous site; refused to hook | Same as above |
| `could not query the eldenring.exe module ...` | Loaded into something that is not the game | Nothing is patched |
| `hook install failed ...` | The detour write failed | Vanilla IGT |
| `CSMenuManImp locator not found or unresolvable ...` | Game patch moved the menu manager | Truncation fix stays active; fades tick like vanilla |
| `CSMenuManImp locator matched more than once ...` | Ambiguous locator | Same as above |
| `game file version X.Y predates the 2.2 layout ...` | Pre-DLC build | Truncation fix only |
| `could not read the game's file version ...` | VERSIONINFO unreadable | Truncation fix only |
| `SoulSplitter (soulmods) already present; yielding ...` | soulmods was already injected when the game loaded (rare; it is normally injected after launch) | IgtNormalizer does not hook; soulmods corrects IGT |
| `SoulSplitter (soulmods.dll) detected in the game process` | SoulSplitter connected and injected soulmods (diagnostic; logged once) | Informational; a yield line follows if it stacks on our site |
| `another IGT hook stacked on the site; yielding ...` | soulmods stacked its detour after the game started | IgtNormalizer switches to pass-through; soulmods corrects IGT |
| `hook site restored to ours; resuming IGT correction` | Another tool that had stacked here cleanly unhooked and restored our detour (rare; SoulSplitter/soulmods never unhooks, so this does not fire on merely closing LiveSplit) | IgtNormalizer resumes correcting IGT |

The freeze's version gate is open-ended upward: on a future game patch the
freeze stays armed. If a patch ever moves the screen-state field, the freeze
condition (an exact screen-state value plus three exact flag bits) makes a
false freeze rare and transient; update the mod, or delete the DLL, if a new
patch misbehaves before an update ships.

## How it works

At startup, on a background thread:

1. If SoulSplitter's `soulmods.dll` is already loaded, stop here and do not
   hook: it is already correcting IGT (the reverse-order case).
2. Scan the executable sections of `eldenring.exe` for SoulSplitter's
   "increment IGT" pattern, which ends exactly on the `mulss` instruction
   that scales the raw frame delta. Refuse to proceed unless the match is
   unique.
3. Scan for SoulSplitter's CSMenuManImp locator (`mov rcx, [rip+disp32]`
   anchored by the instructions that follow) and resolve the displacement to
   the static pointer slot. Read the exe's file version; 2.2+ (app 1.12+,
   the DLC layout) puts the screen state at `CSMenuManImp + 0x730` and the
   fade flag word at `+0x18`.
4. Install an [ilhook](https://docs.rs/ilhook) `JmpBack` hook right after
   the `mulss`. At that point `xmm0` holds the raw frame delta in seconds
   and `xmm1` the scaled value the game is about to truncate. The callback
   overwrites `xmm1` with the accumulator's whole-millisecond output, or
   with `0.0` while a blackscreen fade is active (screen state `0` = in
   game, fade flags bit0 set, bit8 clear, bit16 set). The game's own
   truncating cast then loses nothing.
5. Record the bytes of the detour just written, and keep a low-rate watchdog
   comparing the live hook site against them. If another IGT tool (soulmods,
   injected when LiveSplit connects later) stacks its own detour on the site,
   the callback switches to pass-through so that tool is the single source;
   it resumes automatically if the tool leaves.

The hook stays installed for the process lifetime (it is only ever bypassed,
never removed: unhooking a site the game may be executing, or that another
tool has since stacked on, is never safe).

## Antivirus false positives

A DLL that scans and patches game memory is, structurally, what a game hack
looks like, so ML-based scanners occasionally flag fresh releases. The DLL
embeds full VERSIONINFO metadata, every release is built by the public GitHub
Actions workflow from the tagged source, and each release's provenance is
attested (see the release page's attestation). If you do not want to trust a
binary, build it yourself (below) and compare behavior.

## Building

Windows (MSVC toolchain) for the real DLL:

```
cargo build --lib --release
```

The pure logic (pattern matching, timer arithmetic, freeze decision) builds
and tests on any OS:

```
cargo test --lib
```

## After a game patch

If a new game version breaks a pattern, `tools/verify_igt_patterns.py`
validates both AOBs against an unpacked exe dump and cross-checks the
resolved CSMenuManImp address against
[libeldenring](https://github.com/veeenu/eldenring-practice-tool)'s static
tables:

```
uv run tools/verify_igt_patterns.py path/to/eldenring_dump.exe
```

The patterns are SoulSplitter's; when they drift, the fixed versions usually
land there first (`SoulMemory/EldenRing/EldenRing.cs` for the locator,
`soulmods/src/games/x64/eldenring.rs` for the increment site).

## Attribution and license

The truncation-fix accumulator, the increment-site pattern, the CSMenuManImp
locator, and the blackscreen-fade condition are ported from
[SoulSplitter](https://github.com/FrankvdStam/SoulSplitter) (GPLv3); the
reasoning behind them is documented in FrankvdStam's
[IGT in Souls games explained](https://github.com/FrankvdStam/SoulSplitter/wiki/IGT-in-soulsgames-explained).
This project only repackages that work as a standalone DLL and restricts it to
the race-fairness use case. It is licensed AGPL-3.0 (see `LICENSE`); GPLv3 code
is compatible with it under GPLv3 section 13.
