#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pefile"]
# ///
"""Verify IgtNormalizer's AOB patterns against an unpacked eldenring.exe.

Scans the executable sections for the two patterns in src/aob.rs, resolves the
CSMenuManImp RIP-relative slot, and compares it against libeldenring's static
`cs_menu_man_imp` offsets for known builds. Run it after a game patch, or to
validate the patterns against a new dump before shipping.

The input must be an UNPACKED image (a memory dump, or a build with the
anti-tamper layer stripped); the retail exe on disk is protected and the scan
will find nothing meaningful there.

Usage: uv run tools/verify_igt_patterns.py path/to/eldenring_dump.exe
Exit codes: 0 = everything found (and matching the known table if the build is
known), 1 = a pattern missing/ambiguous or a known-build mismatch.
"""

import sys

import pefile

# Wildcard = None. Keep both patterns byte-identical to src/aob.rs.
INCREMENT_IGT_PATTERN = [
    0x48, 0xC7, 0x44, 0x24, 0x20, 0xFE, 0xFF, 0xFF, 0xFF,  # mov qword [rsp+0x20], -2
    0x0F, 0x29, 0x74, 0x24, 0x40,                          # movaps [rsp+0x40], xmm6
    0x0F, 0x28, 0xF0,                                      # movaps xmm6, xmm0
    0x48, 0x8B, 0x0D, None, None, None, None,              # mov rcx, [rip+?]
    0x0F, 0x28, 0xC8,                                      # movaps xmm1, xmm0
    0xF3, 0x0F, 0x59, 0x0D, None, None, None, None,        # mulss xmm1, [rip+?]
]

CS_MENU_MAN_IMP_PATTERN = [
    0x48, 0x8B, 0x0D, None, None, None, None,              # mov rcx, [rip+disp32]
    0x48, 0x8B, 0x53, 0x08,                                # mov rdx, [rbx+0x08]
    0x48, 0x8B, 0x92, 0xD8, 0x00, 0x00, 0x00,              # mov rdx, [rdx+0xD8]
    0x48, 0x83, 0xC4, 0x20,                                # add rsp, 0x20
    0x5B,                                                  # pop rbx
]
CS_MENU_MAN_IMP_DISP_OFF = 3
CS_MENU_MAN_IMP_INSTR_LEN = 7

# Expected CSMenuManImp slot RVA per exe file version, from libeldenring's
# codegen/base_addresses.rs (the practice-tool's static tables).
KNOWN_CS_MENU_MAN_IMP = {
    "2.2.0": 0x3D6B7B0,
    "2.2.3": 0x3D6B7D0,
    "2.3.0": 0x3D6B7D0,
    "2.4.0": 0x3D6B7B0,
    "2.5.0": 0x3D6B7B0,
    "2.6.0": 0x3D6B7B0,
    "2.6.1": 0x3D6B7B0,
    "2.6.2": 0x3D6B7B0,
    "2.7.0": 0x3D6F820,
    "2.7.1": 0x3D6F820,
    "2.7.2": 0x3D72840,
}


def find_all(image: bytes, regions: list[tuple[int, int]], pattern: list) -> list[int]:
    """Offsets of every pattern match inside the given (start, end) regions."""
    n = len(pattern)
    hits = []
    for start, end in regions:
        end = min(end, len(image))
        for i in range(start, max(start, end - n + 1)):
            if all(p is None or image[i + j] == p for j, p in enumerate(pattern)):
                hits.append(i)
    return hits


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    pe = pefile.PE(sys.argv[1])
    image = pe.get_memory_mapped_image()
    exec_flag = 0x2000_0000  # IMAGE_SCN_MEM_EXECUTE
    regions = [
        (s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize)
        for s in pe.sections
        if s.Characteristics & exec_flag
    ]
    if not regions:
        regions = [(0, len(image))]

    version = None
    try:
        ffi = pe.VS_FIXEDFILEINFO[0]
        version = (
            f"{ffi.FileVersionMS >> 16}.{ffi.FileVersionMS & 0xFFFF}."
            f"{ffi.FileVersionLS >> 16}"
        )
    except (AttributeError, IndexError):
        pass
    print(f"file version: {version or 'unreadable'}")

    ok = True

    hits = find_all(image, regions, INCREMENT_IGT_PATTERN)
    if len(hits) == 1:
        hook_rva = hits[0] + len(INCREMENT_IGT_PATTERN)
        print(f"increment-IGT site: match at RVA 0x{hits[0]:X}, hook at RVA 0x{hook_rva:X}")
    else:
        print(f"increment-IGT site: {len(hits)} matches (need exactly 1)")
        ok = False

    hits = find_all(image, regions, CS_MENU_MAN_IMP_PATTERN)
    if len(hits) == 1:
        off = hits[0]
        disp = int.from_bytes(
            image[off + CS_MENU_MAN_IMP_DISP_OFF : off + CS_MENU_MAN_IMP_DISP_OFF + 4],
            "little",
            signed=True,
        )
        slot_rva = off + CS_MENU_MAN_IMP_INSTR_LEN + disp
        print(f"CSMenuManImp locator: match at RVA 0x{off:X}, slot at RVA 0x{slot_rva:X}")
        expected = KNOWN_CS_MENU_MAN_IMP.get(version)
        if expected is None:
            print("  (build not in the known table; compare the slot RVA by hand)")
        elif expected == slot_rva:
            print(f"  matches libeldenring's cs_menu_man_imp for {version}")
        else:
            print(f"  MISMATCH: libeldenring says 0x{expected:X} for {version}")
            ok = False
    else:
        print(f"CSMenuManImp locator: {len(hits)} matches (need exactly 1)")
        ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
