#!/usr/bin/env python3
import argparse,struct,json,subprocess,re
from pathlib import Path
import yaml

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def parse_fnt(rom):
 off,size=u32(rom,0x40),u32(rom,0x44); f=rom[off:off+size]; count=u16(f,6)
 dirs=[(u32(f,i*8),u16(f,i*8+4),u16(f,i*8+6)) for i in range(count)]
 paths={}; seen=set()
 def walk(i,prefix=""):
  if i>=len(dirs) or i in seen:return
  seen.add(i); sub,first,_=dirs[i];p=sub;fid=first
  while p<len(f):
   n=f[p];p+=1
   if n==0:break
   isdir=n&128;n&=127; name=f[p:p+n].decode("shift_jis","replace");p+=n
   if isdir:
    child=u16(f,p)&0xfff;p+=2;walk(child,(prefix+"/"+name).strip("/"))
   else:paths[fid]=(prefix+"/"+name).strip("/");fid+=1
 walk(0);return paths
def fat_files(rom):
 off,size=u32(rom,0x48),u32(rom,0x4c);out=[]
 for i in range(size//8):
  s,e=struct.unpack_from("<II",rom,off+i*8);out.append(rom[s:e])
 return out
def narc_entries(d):
 p=16;c={}
 while p+8<=len(d):
  t=d[p:p+4];z=u32(d,p+4)
  if z<8 or p+z>len(d):break
  c[t]=d[p+8:p+z];p+=z
 b=c.get(b"BTAF");g=c.get(b"GMIF")
 if b is None or g is None:return []
 n=u16(b,0);out=[]
 for i in range(n):
  s,e=struct.unpack_from("<II",b,4+i*8);out.append(g[s:e])
 return out
def parse_script(blob,defs):
 # Script container: 32-bit relative pointers terminated by 0xFD13.
 addrs=[];p=0
 while p+2<=len(blob) and u16(blob,p)!=0xfd13:
  if p+4>len(blob):break
  rel=struct.unpack_from("<i",blob,p)[0];addrs.append(p+4+rel);p+=4
 allcmd=[]
 def walk(addr,depth=0,visited=None):
  if visited is None:visited=set()
  if depth>12 or addr in visited or addr<0 or addr>=len(blob):return
  visited.add(addr);p=addr;steps=0
  while p+2<=len(blob) and steps<3000:
   start=p;cid=u16(blob,p);p+=2;spec=defs.get(cid)
   if not spec: steps+=1;continue
   vals=[]
   ok=True
   for typ in spec.get("Parameters",[]) or []:
    typ=str(typ).strip()
    n={"ushort":2,"byte":1,"int":4}.get(typ)
    if not n or p+n>len(blob):ok=False;break
    if n==1:v=blob[p]
    elif n==2:v=u16(blob,p)
    else:v=struct.unpack_from("<i",blob,p)[0]
    vals.append(v);p+=n
   if not ok:break
   rec={"offset":start,"id":cid,"name":spec.get("Name",hex(cid)),"args":vals}
   allcmd.append(rec)
   if spec.get("HasFunction") and vals:
    target=p+int(vals[-1]);walk(target,depth+1,visited)
   if spec.get("IsEnd"):break
   steps+=1
 for a in addrs:walk(a)
 return allcmd,addrs
def main():
 ap=argparse.ArgumentParser();ap.add_argument("rom");ap.add_argument("--out",default="script_scan");ap.add_argument("--yaml",default="B2W2.yml");a=ap.parse_args()
 raw=Path(a.rom).read_bytes();paths=parse_fnt(raw);files=fat_files(raw);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
 target=next((i for i,p in paths.items() if p=="a/0/5/6"),None)
 if target is None:raise SystemExit("a/0/5/6 not found")
 defs=yaml.safe_load(Path(a.yaml).read_text(encoding="utf-8-sig"))
 narc=narc_entries(files[target]); summary=[];matches=[]
 for fi,blob in enumerate(narc):
  if fi not in (854,808,14): continue
  cmds,addrs=parse_script(blob,defs)
  if fi in (854,808): (out/f"script_{fi}_disasm.json").write_text(json.dumps({"script_file":fi,"size":len(blob),"pointers":addrs,"commands":cmds},indent=2),encoding="utf8")
  summary.append({"script_file":fi,"size":len(blob),"script_pointers":len(addrs),"commands":len(cmds)})
  for c in cmds:
   name=c["name"].lower();args=c["args"]
   if any(k in name for k in ["givepokemon","setvarpoke","choosepokemon","addboxpokemon","starter"]):
    matches.append({"script_file":fi,**c})
   if c["id"] in [0x10c,0x2ea,0x2e9] or any(v in (495,498,501) for v in args):
    matches.append({"script_file":fi,**c})
 (out/"script_inventory.json").write_text(json.dumps(summary,indent=2),encoding="utf8")
 (out/"starter_command_hits.json").write_text(json.dumps(matches,indent=2),encoding="utf8")
 # Write compact text report with candidate starter-related commands and all nearby commands.
 report=[f"script NARC file ID={target}, entries={len(narc)}",f"parsed script entries={sum(x['script_pointers']>0 for x in summary)}",f"candidate command hits={len(matches)}"]
 for h in matches:report.append(json.dumps(h,ensure_ascii=False))
 (out/"script_hits.txt").write_text("\n".join(report),encoding="utf8")
 print("\n".join(report[:200]))
if __name__=="__main__":main()
