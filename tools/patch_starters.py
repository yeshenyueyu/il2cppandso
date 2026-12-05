#!/usr/bin/env python3
import argparse, struct, hashlib, json, zlib
from pathlib import Path

OLD_TO_NEW={495:493,498:965,501:1000}
# Verified command-argument offsets within script NARC member 854.
PATCHES=[
 (1431,495),(1436,495),(1441,495),(2038,495),(2965,495),(3800,495),(4247,495),
 (1484,498),(1489,498),(1494,498),(2068,498),(2905,498),(3830,498),(4277,498),
 (1518,501),(1523,501),(1528,501),(2079,501),(2935,501),(3841,501),(4288,501),
]
def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def parse_fnt(rom):
 off,size=u32(rom,0x40),u32(rom,0x44); f=rom[off:off+size]
 count=u16(f,6); dirs=[(u32(f,i*8),u16(f,i*8+4)) for i in range(count)]
 paths={};seen=set()
 def walk(i,prefix=""):
  if i>=len(dirs) or i in seen:return
  seen.add(i);sub,first=dirs[i];p=sub;fid=first
  while p<len(f):
   n=f[p];p+=1
   if n==0:break
   isdir=bool(n&0x80);n &= 0x7f
   name=f[p:p+n].decode("shift_jis","replace");p+=n
   if isdir:
    child=u16(f,p)&0x0fff;p+=2;walk(child,(prefix+"/"+name).strip("/"))
   else:
    paths[fid]=(prefix+"/"+name).strip("/");fid+=1
 walk(0);return paths
def parse_narc(d):
 p=16;chunks={}
 while p+8<=len(d):
  tag=d[p:p+4];size=u32(d,p+4)
  if size<8 or p+size>len(d):break
  chunks[tag]=(p,d[p+8:p+size]);p+=size
 if b"BTAF" not in chunks or b"GMIF" not in chunks:raise ValueError("NARC missing BTAF/GMIF")
 return chunks
def bps_varint(v):
 out=bytearray()
 while True:
  x=v&0x7f;v >>= 7
  if v==0:
   out.append(x|0x80);return bytes(out)
  out.append(x);v-=1
def make_bps(src,tgt,changes):
 out=bytearray(b"BPS1")
 out+=bps_varint(len(src));out+=bps_varint(len(tgt));out+=bps_varint(0)
 pos=0
 for off,data in sorted(changes):
  if off>pos:out+=bps_varint(((off-pos-1)<<2)|0);pos=off
  out+=bps_varint(((len(data)-1)<<2)|1);out+=data;pos=off+len(data)
 if pos<len(src):out+=bps_varint(((len(src)-pos-1)<<2)|0)
 out+=struct.pack("<I",zlib.crc32(src)&0xffffffff)
 out+=struct.pack("<I",zlib.crc32(tgt)&0xffffffff)
 out+=struct.pack("<I",zlib.crc32(out)&0xffffffff)
 return bytes(out)
def main():
 ap=argparse.ArgumentParser();ap.add_argument("rom");ap.add_argument("--out",default="starter_patch_out");a=ap.parse_args()
 path=Path(a.rom);src=path.read_bytes()
 digest=hashlib.sha256(src).hexdigest()
 expected="a61a0fefe6cd267e4b193a0992fbbbcfbf414233f8b7c1b7f8d552568a5cca4f"
 if digest!=expected:raise SystemExit(f"ROM SHA256 mismatch: {digest}")
 if src[12:16]!=b"IMWE":raise SystemExit(f"Unexpected game code: {src[12:16]!r}")
 paths=parse_fnt(src);fid=next((i for i,p in paths.items() if p=="a/0/5/6"),None)
 if fid is None:raise SystemExit("NitroFS path a/0/5/6 not found")
 fat_off,fat_size=u32(src,0x48),u32(src,0x4c)
 file_start,file_end=struct.unpack_from("<II",src,fat_off+fid*8)
 narc=src[file_start:file_end];chunks=parse_narc(narc)
 btaf=chunks[b"BTAF"][1];gmif_pos,gmif=chunks[b"GMIF"]
 member=854;start,end=struct.unpack_from("<II",btaf,4+member*8)
 script=bytearray(gmif[start:end])
 if len(script)<4300:raise SystemExit(f"Unexpected script size: {len(script)}")
 changes=[];rows=[]
 for rel,old in PATCHES:
  got=u16(script,rel)
  if got!=old:raise SystemExit(f"Script member 854 offset {rel} expected {old}, got {got}")
  new=OLD_TO_NEW[old]
  struct.pack_into("<H",script,rel,new)
  absolute=file_start+gmif_pos+8+start+rel
  changes.append((absolute,struct.pack("<H",new)))
  rows.append({"script_offset":rel,"rom_offset":absolute,"old_species":old,"new_species":new})
 # Build the target ROM by applying the same 21 two-byte changes.
 tgt=bytearray(src)
 for off,data in changes:tgt[off:off+len(data)]=data
 # Reparse the changed script bytes and ensure all three options were replaced.
 check=bytes(tgt[file_start+gmif_pos+8+start:file_start+gmif_pos+8+start+len(script)])
 for rel,old in PATCHES:
  if u16(check,rel)!=OLD_TO_NEW[old]:raise SystemExit("Post-patch verification failed")
 out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 (out/"pokemon-infinite-black2-starters.nds").write_bytes(tgt)
 bps=make_bps(src,tgt,changes);(out/"pokemon-infinite-black2-starters.bps").write_bytes(bps)
 report={
  "source_sha256":digest,"patched_sha256":hashlib.sha256(tgt).hexdigest(),
  "game_title":src[:12].decode("ascii","replace"),"game_code":src[12:16].decode("ascii","replace"),
  "nitrofs_path":"a/0/5/6","nitrofs_file_id":fid,"script_member":854,
  "script_member_size":len(script),"changed_fields":len(rows),
  "mapping":{"495":"Arceus (493)","498":"Eternatus (965)","501":"Xerneas (1000)"},
  "changes":rows,"bps_size":len(bps),"bps_sha256":hashlib.sha256(bps).hexdigest(),
  "note":"Only the initial starter selection event's species constants and corresponding SetVarPoke display species were changed. Original release asset is untouched."
 }
 (out/"patch_report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf8")
 print(json.dumps({k:v for k,v in report.items() if k not in ("changes",)},ensure_ascii=False,indent=2))
if __name__=="__main__":main()
