import csv,sys,re
import capstone
ROM_PATH="/data/data/com.termux/files/home/storage/AiAgent/mutant-league/scratch/roms/Mutant League Hockey (USA, Europe).md"
LABELS="/data/data/com.termux/files/home/storage/AiAgent/mutant-league/mlh-disasm/labels/functions.csv"
md=capstone.Cs(capstone.CS_ARCH_M68K,capstone.CS_MODE_BIG_ENDIAN|capstone.CS_MODE_M68K_000)
md.detail=True
BRANCH={"bra","bsr","bcc","bcs","beq","bne","bvc","bvs","bpl","bmi","bge","blt","bgt","ble","bhi","bls"}
def load_names():
    d={}
    for r in csv.DictReader(open(LABELS)):
        d[int(r["address"],16)]=r["name"]
    return d
DATA_RANGES=[(0x139a8,0x139bc)]
DATA_RANGES_RESUME=[0x139c2,0x140dc]
def in_data(a):
    for s,e in DATA_RANGES:
        if s<=a<e:
            return True
    return False
def pc_target(addr,size,raw,opstr,mnem):
    import struct as st
    import re as _re
    if "(pc)" in opstr and not _re.search(r"\(pc,[da]", opstr):
        # d16(PC): displacement is the last extension word; base is the
        # disp-word address (jmp bytes 4efaf1ce at 0x11796 -> $10966).
        # movem has a mask word before the disp, so its base is addr+4
        # (BlastEm 68kinst.c adjusts movem disp +2; vasm gate confirms).
        d=st.unpack(">h",raw[-2:])[0]
        if mnem.split(".")[0]=="movem":
            return addr+4+d
        return addr+2+d
    return None
def pctext(addr,size,raw,opstr,mnem=""):
    import re
    t=pc_target(addr,size,raw,opstr,mnem)
    if t is None: return opstr
    return re.sub(r"\$[0-9a-f]+","$%x"%t,opstr,count=1)
def targets(ins):
    m=re.match(r"(b\w\w|db\w\w)\.(b|w)\s+\$([0-9a-f]+)",ins.mnemonic+" "+ins.op_str if False else ins.mnemonic+" "+ins.op_str)
    return []
def follow_target(ins,cur):
    op=ins.op_str
    if "(pc" in op:
        return pc_target(cur,ins.size,bytes(ins.bytes),op,ins.mnemonic)
    return op_abs(op)
def op_abs(opstr):
    m=re.search(r"\$([0-9a-f]+)(?:\.\w)?$",opstr.strip())
    if m: return int(m.group(1),16)
    return None
def walk(rom,seeds):
    code={};covered={};todo=list(seeds);seen=set()
    while todo:
        pc=todo.pop()
        if pc in seen or pc<0 or pc>=len(rom): continue
        seen.add(pc)
        cur=pc
        while True:
            if cur in code or cur<0 or cur>=len(rom): break
            if in_data(cur): break
            try: insns=list(md.disasm(rom[cur:cur+16],cur,1))
            except Exception: break
            if not insns: break
            ins=insns[0]
            if ins.mnemonic in ("dc.w","dc.l"):
                break
            evicted=True
            while evicted:
                evicted=False
                for b in range(cur,cur+ins.size):
                    if b in covered and covered[b]!=cur:
                        squat=covered[b]
                        if cur in seeds and squat not in seeds:
                            sqsz=code[squat].size
                            del code[squat]
                            for bb in range(squat,squat+sqsz):
                                if covered.get(bb)==squat:
                                    del covered[bb]
                            evicted=True
                        break
            squat_at_cur=[b for b in range(cur,cur+ins.size) if b in covered and covered[b]!=cur]
            if squat_at_cur: break
            for b in range(cur,cur+ins.size): covered[b]=cur
            code[cur]=ins
            mn=ins.mnemonic.split('.')[0];op=ins.op_str
            nxt=cur+ins.size
            if mn in ("rts","rte","rtr","trapv","illegal"):
                break
            if mn=="jmp" or mn=="bra":
                t=follow_target(ins,cur)
                if t is not None and t!=cur: todo.append(t)
                break
            if mn=="bsr" or mn in BRANCH:
                t=follow_target(ins,cur)
                if t is not None: todo.append(t)
                cur=nxt;continue
            if mn=="jsr":
                t=follow_target(ins,cur)
                if t is not None: todo.append(t)
                cur=nxt;continue
            if mn.startswith("db"):
                t=follow_target(ins,cur)
                if t is not None: todo.append(t)
                cur=nxt;continue
            cur=nxt
    return code
if __name__=="__main__":
    rom=open(ROM_PATH,"rb").read()
    names=load_names()
    seeds=set(names.keys())
    for i in range(0,0x100,4):
        v=int.from_bytes(rom[i:i+4],"big")
        if v%2==0 and 0<=v<len(rom): seeds.add(v)
    code=walk(rom,seeds)
    print("CODE_INSNS:",len(code),file=sys.stderr)
    cov=sum(1 for _ in code)
    print("SEEDS:",len(seeds),file=sys.stderr)
