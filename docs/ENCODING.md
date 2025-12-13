# Hexagon Instruction Encoding Reference

**STATUS: PARTIALLY VALIDATED.** The field positions and ICLASS values below
are derived from LLVM `lib/Target/Hexagon/HexagonInstrFormats.td` and the
public Qualcomm V73 Programmer's Reference Manual. Sub-opcode bit positions
inside each ICLASS are partially modeled in this scaffold; M2 will replace
the heuristic `op_alu_form` / `op_alu_func` partition with the canonical
`Inst{27-22}` decomposition per instruction class.

## Instruction width

Every Hexagon instruction is a **32-bit little-endian word**. Packets group
1-4 instructions; the parse bits at `[15:14]` of every word delimit packets:

| Parse | Meaning |
|-------|---------|
| `00`  | Duplex (compound 16+16) -- also packet end |
| `01`  | Not end of packet |
| `10`  | Not end of packet |
| `11`  | **End of packet** |

## Token layout

```
 31 30 29 28 27 26 25 24 23 22 21 20 19 18 17 16 15 14 13 12 11 10  9  8  7  6  5  4  3  2  1  0
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|   ICLASS   |     op_mid     |    Rs5         | parse  |    op_lo / Rt5             |    Rd5    |
|  [31:28]   |    [27:22]     |    [20:16]     | [15:14]|    [13:8]                  |   [4:0]   |
+------------+----------------+----------------+--------+----------------------------+-----------+
```

The base.sinc token aliases certain field ranges for convenience:

| Token field   | Bits      | Description |
|---------------|-----------|-------------|
| `iclass`      | [31:28]   | Primary opcode class |
| `op_alu_form` | [27:25]   | ALU form (rrr / rri / shift / combine) |
| `op_alu_func` | [24:21]   | ALU function selector (add/sub/and/.../mpyi) |
| `Rs5`         | [20:16]   | Source register 1 (5-bit) |
| `parse`       | [15:14]   | Packet end marker |
| `Rt5`         | [13:8]    | Source register 2 (subset of [13:8]) |
| `Pu2`         | [10:9]    | Predicate read 1 |
| `Pv2`         | [6:5]     | Predicate read 2 |
| `Pd2`         | [1:0]     | Predicate destination |
| `Rd5` / `Rx5` | [4:0]     | Destination register / in-place destination |
| `s5` / `u5`   | [9:5]     | Signed/unsigned 5-bit immediate |
| `s8`          | [12:5]    | Signed 8-bit immediate (Rd=Rs+#s8) |
| `s16` / `u16` | [20:5]    | Long 16-bit immediate (Rd=#s16, loop targets) |

## Register file

### General registers

R0..R31, each 32-bit. Pairs (R1:R0, R3:R2, ..., R31:R30) are 64-bit overlays
on the same storage. Selected ABI mappings:

| Register | Role |
|----------|------|
| R0-R5    | Argument registers (C ABI) |
| R6-R15   | Caller-saved scratch |
| R16-R28  | Callee-saved |
| R29      | Stack pointer (SP) |
| R30      | Frame pointer (FP) |
| R31      | Link register (LR) |

### Control registers (C0..C31)

| Reg | Name        | Description |
|-----|-------------|-------------|
| C0  | SA0         | Hardware loop 0 start |
| C1  | LC0         | Hardware loop 0 count |
| C2  | SA1         | Hardware loop 1 start |
| C3  | LC1         | Hardware loop 1 count |
| C4  | P3:0        | Predicate aggregate |
| C6/C7 | M0/M1     | Modifier registers |
| C8  | USR         | User status (rounding, saturation, FP flags) |
| C9  | PC          | Program counter |
| C10 | UGP         | User global pointer |
| C11 | GP          | Global pointer (GP-relative addressing base) |
| C12/C13 | CS0/CS1 | Circular-buffer start |
| C14/C15 | UPCYCLE | 64-bit cycle counter |
| C16-C19 | Frame/Pkt | FRAMELIMIT, FRAMEKEY, PKTCOUNTLO/HI |
| C30/C31 | UTIMER  | 64-bit user timer |

### Predicate registers

P0..P3, each 8-bit (only the LSB is architecturally meaningful for the
scalar predicate; for HVX, all 8 bits encode a per-byte-lane mask).

### HVX vector registers

V0..V31, 128 bytes (1024 bits) each on V66+ in 128B mode. Paired form
V(d+1):Vd is 256 bytes. Q0..Q3 are 128-bit vector predicates.

### HMX state

Tile accumulator, bias, weight, and activation buffers (V69+). The Sleigh
module models them as four 2048-byte register regions; the real layout is
mode-dependent.

## Operand encoding

### Source registers

`Rs5` (bits [20:16]) selects R0..R31 for source 1. `Rt5` (low 5 bits of
[13:8]) selects R0..R31 for source 2.

### Destination

`Rd5` / `Rx5` (bits [4:0]) selects R0..R31 for the destination or
in-place destination respectively.

### Immediate forms

| Token   | Bits     | Use |
|---------|----------|-----|
| `s5`/`u5` | [9:5]  | Small shift counts, loop body sizes |
| `s8`    | [12:5]   | ALU register-immediate (Rd=Rs+#s8) |
| `s16`/`u16` | [20:5] | Transfer-immediate, branch / loop targets |

A 6-bit constant extender (CONST_EXT instruction) can widen short
immediates to 32 bits; the scaffold does not yet model the extender slot.

## Address space encoding

Hexagon is a flat 32-bit virtual address space (`ram` in SLEIGH terms).
The cspec maps `r29` as the stack pointer. There is no instruction-bit
encoding of address space -- all data accesses go through the same TLB.

## Packet structure (VLIW)

Each instruction word's parse bits delimit packets of 1-4 slots. Inside
a packet, all reads observe pre-packet register state; writes commit
atomically at packet end (parse = `11`). The scaffold:

1. Disassembles each 32-bit word as a standalone SLEIGH instruction.
2. Emits `HexPacketStart` / `HexPacketEnd` pcodeops at the appropriate
   boundaries (the `emit_packet_end_if(parse)` macro in `hexagon_base.sinc`).
3. The post-disassembly `HexagonAnalyzer.java` pass walks the parse bits
   independently, drops bookmarks at packet starts, and annotates hardware
   loops.

Packet-atomic register-write semantics are **NOT** modeled in this rev.
See M3 of `PLAN.md`.

## Example encodings

**`add(R3, R2, R1)`** -- LLVM A2_add, ICLASS=0xF, form=0, func=0:

```
[31:28]  iclass      = 1111   (0xF)
[27:25]  op_alu_form = 000    (rrr)
[24:21]  op_alu_func = 0000   (add)
[20:16]  Rs5         = 00010  (R2)
[15:14]  parse       = 11     (end of packet)
[13:8]   Rt5         = 000001 (R1)
[7:5]    (unused)    = 000
[4:0]    Rd5         = 00011  (R3)
```

Encoded word: `0xF0_02_C0_03` (little-endian raw bytes: `03 C0 02 F0`).

**`memw(R0) = R1`** -- LLVM S2_storeri_io, ICLASS=0xA, form=0, func=0:

```
[31:28]  iclass      = 1010   (0xA)
[27:25]  op_alu_form = 000    (store)
[24:21]  op_alu_func = 0000   (word)
[20:16]  Rs5         = 00000  (R0, base address)
[15:14]  parse       = 11     (end of packet)
[13:8]   Rt5         = 000001 (R1, value)
[7:5]    (unused)    = 000
[4:0]    Rd5         = 00000  (unused for stores)
```

Encoded word: `0xA0_00_C1_00`.

## References

- LLVM `llvm/lib/Target/Hexagon/HexagonInstrFormats.td`
- LLVM `llvm/lib/Target/Hexagon/HexagonInstrInfoV66.td` (and V68/V69/V73/V75)
- Qualcomm Hexagon V73 Programmer's Reference Manual, Chapters 11-13
- LLVM Hexagon target subtarget tables
  (`llvm/lib/Target/Hexagon/HexagonSubtarget.cpp`)
- `clang/include/clang/Basic/BuiltinsHexagon*.def` -- intrinsic mapping
- See `docs/REFERENCES.md` for full citation list.
