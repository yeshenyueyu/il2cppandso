#!/usr/bin/env python3
"""Compact inventory for the exact NDS ROM in Release 2.0."""
from __future__ import annotations
import csv, hashlib, json, re, sys
from pathlib import Path
import ndspy.rom

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def as_text(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).decode("ascii", "replace").rstrip("\0")
    return str(v) if v is not None else None

def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: analyze_nds.py ROM.nds OUTPUT_DIR")
    rom_path, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    rom = ndspy.rom.NintendoDSRom.fromFile(str(rom_path))
    raw = rom_path.read_bytes()
    header = {
        "input_file": rom_path.name, "file_size_bytes": len(raw),
        "sha256": sha256(raw), "title": as_text(rom.name),
        "game_code": as_text(rom.idCode), "maker_code": as_text(getattr(rom, "developerCode", None)),
        "unit_code": rom.unitCode, "device_capacity": rom.deviceCapacity,
        "arm9_size": len(rom.arm9), "arm7_size": len(rom.arm7),
    }
    (out/"rom_header.json").write_text(json.dumps(header, ensure_ascii=False, indent=2), encoding="utf-8")

    # ndspy Folder stores files as names + consecutive IDs; use filenameOf()
    # instead of treating entries as objects (the earlier walker was incorrect).
    paths = {}
    folder = rom.filenames
    for fid in range(len(rom.files)):
        try:
            name = folder.filenameOf(fid)
        except Exception:
            name = None
        if name:
            paths[fid] = name

    rows, narc_rows = [], []
    for fid, data in enumerate(rom.files):
        data = bytes(data or b"")
        path = paths.get(fid, f"<unnamed:{fid}>")
        row = {"file_id": fid, "path": path, "size": len(data),
               "sha256": sha256(data), "magic": data[:4].decode("ascii", "replace")}
        rows.append(row)
        if data[:4] == b"NARC":
            narc_rows.append(row)
    with (out/"files.csv").open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=["file_id","path","size","sha256","magic"])
        w.writeheader(); w.writerows(rows)
    (out/"narc_index.json").write_text(json.dumps(narc_rows, ensure_ascii=False, indent=2), encoding="utf-8")

    # Preserve only executable code needed for the next targeted pass.
    (out/"arm9.bin").write_bytes(bytes(rom.arm9))
    (out/"arm7.bin").write_bytes(bytes(rom.arm7))
    overlay_meta = []
    for table_name in ("arm9OverlayTable", "arm7OverlayTable"):
        table = getattr(rom, table_name, []) or []
        for i, ov in enumerate(table):
            overlay_meta.append({"table": table_name, "index": i,
                                 "overlay_id": getattr(ov,"overlayID",None),
                                 "ram_address": getattr(ov,"ramAddress",None),
                                 "ram_size": getattr(ov,"ramSize",None),
                                 "bss_size": getattr(ov,"bssSize",None),
                                 "file_id": getattr(ov,"fileID",None),
                                 "compressed_size": getattr(ov,"compressedSize",None)})
    (out/"overlay_table.json").write_text(json.dumps(overlay_meta, indent=2), encoding="utf-8")
    terms = re.compile(r"(pokemon|personal|waza|move|evo|encount|starter|script|msg|text|trainer|battle|\\ba/)", re.I)
    likely = [r for r in rows if terms.search(r["path"])]
    (out/"likely_relevant_files.json").write_text(json.dumps(likely, ensure_ascii=False, indent=2), encoding="utf-8")
    (out/"report.txt").write_text(
        "ROM inventory (exact Release 2.0 asset)\n" +
        json.dumps(header, ensure_ascii=False, indent=2) +
        f"\nNitroFS entries: {len(rows)}\nNARC archives: {len(narc_rows)}\nNamed files: {len(paths)}\n",
        encoding="utf-8")
    print((out/"report.txt").read_text(encoding="utf-8"))

if __name__ == "__main__":
    main()
