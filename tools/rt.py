import subprocess,sys
R="/data/data/com.termux/files/home/storage/AiAgent/mutant-league"
S=R+"/scratch"
start,end=sys.argv[1],sys.argv[2]
asm=open(S+"/rt.asm","w")
r=subprocess.run(["python3",R+"/mlh-disasm/tools/disasm.py",start,end],capture_output=True,text=True)
asm.write(r.stdout);asm.close()
if r.returncode!=0:
    print("DISASM_FAIL");print(r.stderr[-500:]);sys.exit(1)
r=subprocess.run([S+"/vasm-src/vasmm68k_oldstyle","-Fbin","-o",S+"/rt.bin",S+"/rt.asm"],capture_output=True,text=True)
errs=[l for l in r.stdout.splitlines()+r.stderr.splitlines() if "error" in l.lower()]
print("VASM_ERRORS:",len(errs))
for l in errs[:8]: print(l[:160])
if errs: sys.exit(2)
rom=open(S+"/roms/Mutant League Hockey (USA, Europe).md","rb").read()
bin=open(S+"/rt.bin","rb").read()
a=int(start,16);want=rom[a:a+len(bin)]
print("LEN",len(bin),"expected",int(end,16)-a)
if bin==want: print("ROUNDTRIP_CLEAN")
else:
    n=sum(1 for x,y in zip(bin,want) if x!=y)
    print("DIFF_BYTES:",n)
    for i,(x,y) in enumerate(zip(bin,want)):
        if x!=y:
            print("first diff at +$%x: got %02x want %02x"%(i,x,y));break
