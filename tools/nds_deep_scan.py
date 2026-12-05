#!/usr/bin/env python3
import argparse, csv, hashlib, json, struct, zipfile, io, re
import ndspy.codeCompression
from pathlib import Path

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def parse_fnt(rom):
    off,size=u32(rom,0x40),u32(rom,0x44)
    fnt=rom[off:off+size]
    if len(fnt)<8: raise ValueError("invalid FNT")
    count=u16(fnt,6)
    dirs=[]
    for i in range(count):
        p=i*8
        dirs.append((u32(fnt,p),u16(fnt,p+4),u16(fnt,p+6)))
    result={}
    seen=set()
    def walk(idx,prefix=""):
        if idx>=len(dirs) or idx in seen: return
        seen.add(idx)
        sub,first,_=dirs[idx]; pos=sub; fid=first
        while pos<len(fnt):
            n=fnt[pos]; pos+=1
            if n==0: break
            isdir=bool(n&0x80); n &= 0x7f
            name=fnt[pos:pos+n].decode("shift_jis","replace"); pos+=n
            if isdir:
                child=u16(fnt,pos) & 0x0fff; pos+=2
                walk(child, (prefix+"/"+name).strip("/"))
            else:
                result[fid]=(prefix+"/"+name).strip("/")
                fid+=1
    walk(0)
    return result,off,size,count

def parse_narc(data):
    if data[:4]!=b"NARC": return []
    p=16; chunks={}
    while p+8<=len(data):
        tag=data[p:p+4]; sz=u32(data,p+4)
        if sz<8 or p+sz>len(data): break
        chunks[tag]=data[p+8:p+sz]; p+=sz
    b=chunks.get(b"BTAF")
    gm=chunks.get(b"GMIF")
    if b is None or gm is None: return []
    n=u16(b,0); out=[]
    for i in range(n):
        s,e=struct.unpack_from("<II",b,4+i*8)
        out.append(gm[s:e])
    return out

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("rom")
    ap.add_argument("--out",default="nds_deep_report")
    a=ap.parse_args(); raw=Path(a.rom).read_bytes(); out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    paths,fntoff,fntsize,dircount=parse_fnt(raw)
    arm9_off,arm9_size=u32(raw,0x20),u32(raw,0x2c)
    arm9_raw=raw[arm9_off:arm9_off+arm9_size]
    (out/"arm9_main_raw.bin").write_bytes(arm9_raw)
    try:
        arm9_dec=ndspy.codeCompression.decompress(arm9_raw)
    except Exception:
        arm9_dec=arm9_raw
    (out/"arm9_main_decoded.bin").write_bytes(arm9_dec)
    (out/"arm9_main_info.json").write_text(json.dumps({"rom_offset":hex(arm9_off),"ram_address":hex(u32(raw,0x28)),"stored_size":len(arm9_raw),"decoded_size":len(arm9_dec)},indent=2),encoding="utf8")
    fat_off,fat_size=u32(raw,0x48),u32(raw,0x4c)
    filecount=fat_size//8
    fat=[]
    for i in range(filecount):
        s,e=struct.unpack_from("<II",raw,fat_off+i*8)
        fat.append(raw[s:e] if e>=s else b"")
    rows=[]
    for i,d in enumerate(fat):
        rows.append({"id":i,"path":paths.get(i,f"UNNAMED_{i:04d}"),"size":len(d),"sha256":hashlib.sha256(d).hexdigest(),"magic":d[:4].decode("ascii","replace")})
    with (out/"nitrofs_files.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    (out/"fnt_info.json").write_text(json.dumps({"fnt_offset":fntoff,"fnt_size":fntsize,"directory_count":dircount,"file_count":filecount,"named_count":len(paths),"game_title":raw[0:12].decode("ascii","replace"),"game_code":raw[12:16].decode("ascii","replace"),"sha256":hashlib.sha256(raw).hexdigest()},indent=2),encoding="utf8")
    # Overlay tables: preserve the exact file IDs and metadata needed for ARM9 code analysis.
    ov=[]
    for label,offpos,sizepos in (("arm9",0x50,0x54),("arm7",0x58,0x5c)):
        off,size=u32(raw,offpos),u32(raw,sizepos)
        if not off or not size: continue
        table=raw[off:off+size]
        for j in range(size//32):
            rec=table[j*32:(j+1)*32]
            overlay_id,ram,ram_size,bss,static_start,static_end,file_id,compressed_word=struct.unpack_from("<8I",rec)
            raw_overlay=fat[file_id] if file_id<len(fat) else b""
            compressed_size=compressed_word & 0x00ffffff
            decompress_error=None
            try:
                d=ndspy.codeCompression.decompress(raw_overlay) if raw_overlay else raw_overlay
            except ValueError as exc:
                # This ROM's BLZ trailer uses 0x00 header padding where ndspy expects 0xFF.
                # Normalize only the padding bytes, then decode the original compressed stream.
                if raw_overlay and "Header padding isn't entirely 0xFF" in str(exc):
                    patched=bytearray(raw_overlay)
                    header_len=patched[-5]
                    if 8 <= header_len <= 0x20:
                        patched[-header_len:-8]=b"\xff"*(header_len-8)
                        d=ndspy.codeCompression.decompress(bytes(patched))
                    else:
                        d=raw_overlay
                        decompress_error=str(exc)
                else:
                    d=raw_overlay
                    decompress_error=str(exc)
            except Exception as exc:
                d=raw_overlay
                decompress_error=str(exc)
            compressed=(len(d)!=len(raw_overlay))
            ov.append({"cpu":label,"overlay_id":overlay_id,"ram_address":hex(ram),"ram_size":ram_size,"bss_size":bss,"static_init_start":hex(static_start),"static_init_end":hex(static_end),"file_id":file_id,"path":paths.get(file_id,f"UNNAMED_{file_id:04d}"),"compressed":compressed,"compressed_word":hex(compressed_word),"compressed_size":compressed_size,"stored_size":len(raw_overlay),"decompressed_size":len(d),"decompress_error":decompress_error})
            if d:
                (out/f"{label}_overlay_{overlay_id:03d}_file_{file_id:04d}.bin").write_bytes(d)
    (out/"overlays.json").write_text(json.dumps(ov,indent=2),encoding="utf8")
    # Extract script/event/data NARCs and compact metadata from all archives.
    key=re.compile(r"(script|event|scenario|starter|personal|pokemon|waza|move|evo|encount|trainer|battle|pl_personal|msg|text)",re.I)
    narc_summary=[]; candidates=[]
    for i,d in enumerate(fat):
        path=paths.get(i,f"UNNAMED_{i:04d}")
        if d[:4]==b"NARC":
            members=parse_narc(d)
            narc_summary.append({"file_id":i,"path":path,"size":len(d),"members":len(members),"member_sizes":[len(x) for x in members[:80]]})
            if key.search(path):
                fn=out/f"candidate_{i:04d}_{re.sub(r'[^A-Za-z0-9_.-]','_',path)}.narc"
                fn.write_bytes(d); candidates.append({"file_id":i,"path":path,"artifact":fn.name,"members":len(members)})
    # Export the actual species data archives to verify expanded species IDs against this ROM.
    for wanted,filename in (("a/0/0/2","system_text.narc"),("a/0/0/3","script_text.narc"),("a/0/5/6","script_archive.narc"),("a/0/1/6","species_personal.narc"),("a/0/1/8","species_level_moves.narc"),("a/0/1/9","species_evolutions.narc"),("a/0/2/0","species_baby.narc"),("a/1/2/4","species_egg_moves.narc")):
        archive_id=next((i for i,p in paths.items() if p==wanted),None)
        if archive_id is not None:
            (out/filename).write_bytes(fat[archive_id])
    # Keep small files with likely code/data names, plus all overlay binaries.
    for i,d in enumerate(fat):
        path=paths.get(i,"")
        if path and key.search(path) and d[:4]!=b"NARC" and len(d)<=2_000_000:
            fn=out/f"file_{i:04d}_{re.sub(r'[^A-Za-z0-9_.-]','_',path)}"
            fn.write_bytes(d)
    (out/"narc_summary.json").write_text(json.dumps(narc_summary,indent=2),encoding="utf8")
    (out/"named_candidates.json").write_text(json.dumps(candidates,indent=2),encoding="utf8")
    print("ROM",raw[0:12].decode("ascii","replace"),raw[12:16].decode("ascii","replace"),"files",filecount,"named",len(paths),"NARCs",len(narc_summary),"overlays",len(ov))
if __name__=="__main__": main()

# Re-run exact IMWE overlay extraction for runtime cheat-address verification.
