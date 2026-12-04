# MLH ROM section map (coderived, 2026-12-05)

Source: walker code set (24725 insns) + oracle coverage (attract + menus:
13083 addrs) + 4KB entropy sweep. All reassembly byte-identical.

- 0x000-0x1FF: vectors (0x000-0x0FF) + ROM header (0x100-0x1FF,
  checksum field at 0x18E, serial at 0x180).
- 0x200-0x18D89: code+tables region. 181 code runs, about 85KB
  (68.5KB executed hot, 17KB cold). 47 data gaps of 64B-plus live
  inside it: jump tables, byte/word lookup tables, text fragments.
  Largest data gaps: 0x15C90 (3118B), 0x17F06 (2048B), 0x327C (1036B),
  0x169D6 (860B), 0x436 (602B, right after vectors: early init tables).
  Carved tables: 0x139A8-0x139BB d4-indexed bytes (see LEDGER F2).
- 0x18D8A-0x1FFD60: asset desert, about 1.995MB. Starts exactly at the
  forum team-data address: team structs (23 x 158B), player data
  (14B each, 16B enforcers, 482 entries), coach offsets from 0x1B668.
  Text blocks (printable-heavy 4KB pages): 0x25D00-0x26D00, 0x3FD00,
  0x45D00-0x47D00, 0x4CD00-0x65D00 (about 80KB: dialogue and roster
  text), 0xBDD00. The rest is tile and sprite graphics plus packed
  binary (low-entropy fills alternate with mid-entropy art pages).
- 0x1FFD60-0x1FFD82: tail code (checksum routine area, executed).
- 0x1FFD84-0x200000: end padding (low entropy fill).

Cold code (17KB, never executed in attract+menus) is gameplay paths
plus possibly more data; on-ice coverage will reclassify leftovers.
