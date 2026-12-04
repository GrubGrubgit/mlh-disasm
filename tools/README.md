# mlh-disasm/tools - L1 pipeline (work in progress, gate: 0 diff bytes)

- disasm.py: capstone 68k linear-range disassembler plus normalizer (BITMEM
  sizes, .w index strip, absneg negatives, paren space strip). ROM and labels
  paths are absolute device paths at the top of the file.
- traverse.py: code walker from label seeds (0x200 and up) plus vector
  targets; overlap and clash guard; follows bra/bsr/bcc/jsr/jmp/dbx.
  movem-(d16,PC) base = A+4 fix lives in pc_target/pctext. Single-extension
  (d16,PC) base = A+2: capstone and vasm already agree, do NOT touch
  (ground truth is the BlastEm m68k.cpu DSL).
- emit_full.py: full-ROM emit to scratch/full.asm (org 0, labels, db gaps);
  .l-index instructions are emitted as dw exact bytes (5 cases).
- cmp_full.py: byte-compare scratch/full.bin against the ROM; prints
  DIFF_BYTES plus the first 8 sites.
- rt.py: small round-trip helper, see source.

Assembler: vasm m68k-oldstyle at scratch/vasm-src/vasmm68k_oldstyle. ALWAYS
pass -no-opt: without it vasm peephole-optimizes (move.l to moveq and
friends) and byte-exactness is impossible. Data directives are db/dw with
explicit sizes; negative form for .w absolutes above 0x7FFF; branch targets
as 0x-hex; index registers take no size suffix.

Status 2026-12-05: full-ROM assemble, 0 errors, exact 2097152 bytes,
5 diff bytes at the 0x139AC cluster (got 00, want 03/07/03/07/67 hex,
spaced 4 bytes apart). Suspects: nonzero-high-byte ori.b immediates (EA
assembler idiom) or a movep-disp misdecode. See parent CURRENT_TASK for
xrefs and next steps.
