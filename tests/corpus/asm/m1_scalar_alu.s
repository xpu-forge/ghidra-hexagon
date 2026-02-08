// M1 scalar ALU corpus -- single-slot packets exercising the integer ALU
// constructors landed in M1 (hexagon_alu.sinc).
//
// Each instruction is wrapped in { } so it forms a 1-slot packet whose parse
// bits are 0b11 (end-of-packet). This is the simplest form llvm-mc accepts
// and the form Ghidra disasm will produce one listing entry per word for.
//
// Assembled with:
//   llvm-mc --triple=hexagon-unknown-unknown -filetype=obj \
//       m1_scalar_alu.s -o m1_scalar_alu.o

	.text
	.global _start
_start:
	{ r0 = add(r1, r2) }
	{ r3 = sub(r4, r5) }
	{ r6 = and(r7, r8) }
	{ r9 = or(r10, r11) }
	{ r12 = xor(r13, r14) }
	{ r15 = neg(r16) }
	{ r17 = not(r18) }
	{ r19 = r20 }
	{ r21 = asl(r22, r23) }
	{ r24 = asr(r25, r26) }
	{ r27 = lsr(r28, r29) }
	{ r0 = mpyi(r1, r2) }
	{ r3 = add(r4, #5) }
	{ r6 = #1234 }
