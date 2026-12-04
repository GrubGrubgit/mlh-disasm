import sys,re
sys.path.insert(0,"/data/data/com.termux/files/home/storage/AiAgent/mutant-league/mlh-disasm/tools")
import traverse,disasm
rom=open(traverse.ROM_PATH,"rb").read()
names=traverse.load_names()
seeds=set(a for a in names if a>=0x200)
for i in range(0,0x100,4):
    v=int.from_bytes(rom[i:i+4],"big")
    if v%2==0 and 0x200<=v<len(rom): seeds.add(v)
seeds.update(traverse.DATA_RANGES_RESUME if hasattr(traverse,"DATA_RANGES_RESUME") else [0x139c2])
for _cov in ["/data/data/com.termux/files/home/storage/AiAgent/mutant-league/scratch/cov-hockey.txt", "/data/data/com.termux/files/home/storage/AiAgent/mutant-league/scratch/cov-play.txt"]:
    try:
        _f = open(_cov)
    except OSError:
        continue
    for _ln in _f:
        _s = _ln.strip().split()
        if len(_s) == 2:
            try:
                _a = int(_s[0], 16)
            except ValueError:
                continue
            if 0x200 <= _a < len(rom):
                seeds.add(_a)
code=traverse.walk(rom,seeds)
print("CODE_INSNS:",len(code),"SEEDS:",len(seeds))
def sym(n):
    return re.sub(r"[^A-Za-z0-9_]","_",n)
addrs=sorted(code)
longidx=0
out=open("/data/data/com.termux/files/home/storage/AiAgent/mutant-league/scratch/full.asm","w")
out.write("\torg 0\n")
pc=0
for a in addrs:
    if a>pc:
        while pc<a:
            n=min(16,a-pc)
            out.write("\tdb "+",".join("$%02x"%b for b in rom[pc:pc+n])+"\n")
            pc+=n
    if a in names: out.write(sym(names[a])+":\n")
    ins=code[a]
    mnem,opstr=disasm.norm(ins.mnemonic,ins.op_str)
    opstr=traverse.pctext(a,ins.size,bytes(ins.bytes),opstr,ins.mnemonic)
    if disasm.has_long_index(opstr):
        bs=bytes(ins.bytes)
        assert len(bs)%2==0
        out.write("\tdw "+",".join("$%04x"%(bs[i]*256+bs[i+1]) for i in range(0,len(bs),2))+"\n")
        longidx+=1
    else:
        out.write("\t"+mnem+" "+opstr+"\n")
    pc=a+ins.size
while pc<len(rom):
    n=min(16,len(rom)-pc)
    out.write("\tdb "+",".join("$%02x"%b for b in rom[pc:pc+n])+"\n")
    pc+=n
out.close()
print("EMITTED longidx_dc:",longidx)
