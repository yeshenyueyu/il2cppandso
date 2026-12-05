#!/usr/bin/env python3
"""First-pass structural inventory for the exact NDS ROM supplied by this repo."""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
from pathlib import Path

import ndspy.rom

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return value[:100] or "unnamed"

def get_attr(obj, *names, default=None):
    for name in names:
        try:
            value = getattr(obj, name)
        except Exception:
            continue
        if value is not None:
            return value
    return default

def walk_directory(directory, prefix=""):
    """Walk ndspy NitroFSDirectory while tolerating minor ndspy API differences."""
    name = get_attr(directory, "name", default="")
    current = "/".join(x for x in (prefix, str(name) if name else "") if x)
    dirs = get_attr(directory, "directories", "dirs", default=[]) or []
    files = get_attr(directory, "files", default=[]) or []
    for item in files:
        fname = str(get_attr(item, "name", default=""))
        fid = get_attr(item, "id", "fileID", "fileId", default=None)
        if fid is not None:
            yield int(fid), "/".join(x for x in (current, fname) if x)
    for child in dirs:
        yield from walk_directory(child, current)

def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: analyze_nds.py ROM.nds OUTPUT_DIR")
    rom_path = Path(sys.argv[1])
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    archives_dir = out / "archives"
    binaries_dir = out / "binaries"
    archives_dir.mkdir(exist_ok=True)
    binaries_dir.mkdir(exist_ok=True)

    raw = rom_path.read_bytes()
    rom = ndspy.rom.NintendoDSRom.fromFile(str(rom_path))

    header = {
        "input_file": rom_path.name,
        "file_size_bytes": len(raw),
        "sha256": sha256(raw),
        "title": get_attr(rom, "name"),
        "game_code": get_attr(rom, "idCode"),
        "maker_code": get_attr(rom, "makerCode"),
        "unit_code": get_attr(rom, "unitCode"),
        "device_capacity": get_attr(rom, "deviceCapacity"),
        "arm9_size": len(get_attr(rom, "arm9", default=b"") or b""),
        "arm7_size": len(get_attr(rom, "arm7", default=b"") or b""),
        "ndspy_version": getattr(__import__("ndspy"), "__version__", "unknown"),
    }
    (out / "rom_header.json").write_text(
        json.dumps(header, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )

    files = list(get_attr(rom, "files", default=[]) or [])
    paths = {}
    tree = get_attr(rom, "filenames", "filenameTable", default=None)
    if tree is not None:
        try:
            paths = dict(walk_directory(tree))
        except Exception as exc:
            (out / "filename_tree_error.txt").write_text(repr(exc), encoding="utf-8")

    rows = []
    narc_rows = []
    for file_id, data in enumerate(files):
        if data is None:
            data = b""
        if not isinstance(data, (bytes, bytearray)):
            try:
                data = bytes(data)
            except Exception:
                data = b""
        data = bytes(data)
        path = paths.get(file_id, f"file_{file_id:04d}.bin")
        row = {
            "file_id": file_id,
            "path": path,
            "size": len(data),
            "sha256": sha256(data),
            "magic_hex": data[:16].hex(),
        }
        rows.append(row)
        if data[:4] == b"NARC":
            archive_name = f"{file_id:04d}_{safe_name(path.replace('/', '_'))}.narc"
            (archives_dir / archive_name).write_bytes(data)
            narc_rows.append({
                **row,
                "artifact_path": f"archives/{archive_name}",
                "narc_bom": data[4:6].hex() if len(data) >= 6 else "",
                "narc_version": data[6:8].hex() if len(data) >= 8 else "",
            })

    with (out / "files.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=["file_id", "path", "size", "sha256", "magic_hex"])
        writer.writeheader()
        writer.writerows(rows)
    (out / "narc_index.json").write_text(
        json.dumps(narc_rows, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # Keep the executable sections and overlay metadata available for the next analysis pass.
    for attr, filename in (("arm9", "arm9.bin"), ("arm7", "arm7.bin")):
        data = get_attr(rom, attr, default=None)
        if isinstance(data, (bytes, bytearray)):
            (binaries_dir / filename).write_bytes(bytes(data))

    for attr, prefix in (("arm9Overlays", "arm9_overlay"), ("arm7Overlays", "arm7_overlay")):
        overlays = get_attr(rom, attr, default=[]) or []
        for idx, overlay in enumerate(overlays):
            data = get_attr(overlay, "data", default=None)
            if isinstance(data, (bytes, bytearray)):
                (binaries_dir / f"{prefix}_{idx:03d}.bin").write_bytes(bytes(data))

    # Surface likely starter, species, move, evolution and script-related filenames.
    terms = re.compile(r"(pokemon|pok[eé]mon|personal|pl_personal|waza|move|evo|encount|starter|script|msg|text|trainer|battle|platinum)", re.I)
    candidates = [r for r in rows if terms.search(r["path"])]
    (out / "likely_relevant_files.json").write_text(
        json.dumps(candidates, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    summary = [
        "NDS ROM first-pass structural report",
        json.dumps(header, ensure_ascii=False, indent=2, default=str),
        f"NitroFS file entries: {len(rows)}",
        f"NARC archives identified by NARC magic: {len(narc_rows)}",
        f"Files with likely relevant names: {len(candidates)}",
        "",
        "Important: this is an inventory pass, not yet a verified starter-selection or cheat-code analysis.",
        "The next pass must inspect the exact ROM's ARM9/overlays and relevant archive contents before calculating addresses or writing a cheat.",
    ]
    (out / "report.txt").write_text("\n".join(summary), encoding="utf-8")
    print("\n".join(summary))

if __name__ == "__main__":
    main()
