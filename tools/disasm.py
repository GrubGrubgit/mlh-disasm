import csv,sys,re
import capstone
ROM_PATH="/data/data/com.termux/files/home/storage/AiAgent/mutant-league/scratch/roms/Mutant League Hockey (USA, Europe).md"
LABELS="/data/data/com.termux/files/home/storage/AiAgent/mutant-league/mlh-disasm/labels/functions.csv"
md=capstone.Cs(capstone.CS_ARCH_M68K,capstone.CS_MODE_BIG_ENDIAN|capstone.CS_MODE_M68K_000)
md.detail=False
BITMEM={"btst","bset","bchg","bclr"}
CTRL={"bra","bsr","bcc","bcs","beq","bne","bvc","bvs","bpl","bmi","bge","blt","bgt","ble","bhi","bls","dbt","dbf","dbra","dbcc","dbcs","dbeq","dbne","dbvc","dbvs","dbpl","dbmi","dbge","dblt","dbgt","dble","dbhi","dbls"}
def load_names():
    d={}
    for r in csv.DictReader(open(LABELS)):
        d[int(r["address"],16)]=r["name"]
    return d
def absneg(opstr,base):
    if base in CTRL:
        return opstr
    out="";i=0;n=len(opstr)
    hexd="0123456789abcdef"
    while i<n:
        c=opstr[i]
        if c==chr(36) and i+1<n:
            j=i+1;h=""
            while j<n and opstr[j] in hexd:
                h+=opstr[j];j+=1
            if h and j+1<n and opstr[j]=="." and opstr[j+1]=="w":
                v=int(h,16)
                if v>0x7fff:
                    out+="-"+chr(36)+"%x.w"%(0x10000-v);i=j+2;continue
                out+=chr(36)+h+".w";i=j+2;continue
        out+=c;i+=1
    return out
def idxstrip(opstr):
    def fix(m):
        return ","+m.group(1)+m.group(2)+")"
    return re.sub(r",([da])([0-7])\.w\)",fix,opstr)
def norm(mnem,opstr):
    if mnem=="illegal":
        return "illegal",""
    base=mnem.split(".")[0]
    if base in BITMEM:
        parts=opstr.split(",",1)
        dest=(parts[1] if len(parts)>1 else parts[0]).strip()
        if len(dest)==2 and dest[0] in "da" and dest[1] in "01234567":
            mnem=base+".l"
        else:
            mnem=base
    opstr=re.sub(r"\([^)]*\)",lambda m:m.group(0).replace(" ",""),opstr)
    opstr=idxstrip(opstr)
    opstr=absneg(opstr,base)
    return mnem,opstr
def has_long_index(opstr):
    return re.search(r",[da][0-7]\.l\)",opstr) is not None
def dis_range(rom,start,end,names):
    out=[];pc=start
    while pc<end:
        chunk=rom[pc:end+16]
        progressed=False
        for ins in md.disasm(chunk,pc):
            if ins.address>=end: break
            if ins.address in names: out.append(names[ins.address]+":")
            mnem,opstr=norm(ins.mnemonic,ins.op_str)
            out.append("\t"+mnem+" "+opstr)
            pc=ins.address+ins.size;progressed=True
        if not progressed:
            out.append("\tdw $%04x"%(rom[pc]*256+rom[pc+1]))
            pc+=2
    return out
if __name__=="__main__":
    rom=open(ROM_PATH,"rb").read()
    names=load_names()
    start=int(sys.argv[1],16);end=int(sys.argv[2],16)
    print("\torg $%x"%start)
    for line in dis_range(rom,start,end,names): print(line)
