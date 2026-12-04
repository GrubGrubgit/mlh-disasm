S="/data/data/com.termux/files/home/storage/AiAgent/mutant-league/scratch"
rom=open(S+"/roms/Mutant League Hockey (USA, Europe).md","rb").read()
bin=open(S+"/full.bin","rb").read()
print("lens:",len(rom),len(bin))
nd=sum(1 for x,y in zip(bin,rom) if x!=y)
print("DIFF_BYTES:",nd)
n=0
for i,(x,y) in enumerate(zip(bin,rom)):
    if x!=y:
        print("diff at $%x: got %02x want %02x | rom: %s"%(i,x,y,rom[max(0,i-6):i+10].hex()))
        n+=1
        if n>=8: break
