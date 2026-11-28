#!/usr/bin/env python3
"""Convert a flat binary and linked ELF symbol table into a C++ header."""

import argparse
import subprocess
from pathlib import Path


SYMBOLS = [
    ("kCaveOffPadHook", "PadReadStateHook"),
    ("kCaveOffRegBufHook", "RegisterBuffers2Hook"),
    ("kCaveOffSubmitFlipHook", "SubmitFlipHook"),
    ("kCaveOffDcbFlipHook", "DcbSetFlipHook"),
]


def parse_symbols(nm_bin: str, elf_path: Path) -> dict[str, int]:
    out = subprocess.check_output([nm_bin, "-n", str(elf_path)], text=True)
    result: dict[str, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            addr = int(parts[0], 16)
            name = parts[2]
            result[name] = addr
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("bin", type=Path)
    parser.add_argument("elf", type=Path)
    parser.add_argument("nm", type=str)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    data = args.bin.read_bytes()
    syms = parse_symbols(args.nm, args.elf)

    if "g_caveHeader" not in syms:
        raise SystemExit(f"Missing symbol g_caveHeader in {args.elf}")
    base = syms["g_caveHeader"]
    if base != 0:
        raise SystemExit(f"g_caveHeader must be at offset 0x0, got 0x{base:X}")

    lines = [
        "#pragma once",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "",
    ]
    for const_name, sym_name in SYMBOLS:
        if sym_name not in syms:
            raise SystemExit(f"Missing symbol {sym_name} in {args.elf}")
        off = syms[sym_name] - base
        if off <= 0 or off >= len(data):
            raise SystemExit(f"Invalid offset 0x{off:X} for {sym_name} (size=0x{len(data):X})")
        lines.append(f"static constexpr uint64_t {const_name} = 0x{off:X}ULL;")

    lines.append(f"static constexpr size_t kCaveStubSize = {len(data)};")
    lines.append("static const uint8_t kCaveStub[] = {")
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02X}" for b in data[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    lines.append("")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
