// M3c HVX corpus -- single-slot packets exercising the HVX vector constructors
// landed in hexagon_hvx.sinc.
//
// Each instruction is wrapped in { } so it forms a 1-slot packet whose parse
// bits are 0b11 (end-of-packet). Multi-slot packets mixing HVX with scalar
// ops are exercised by m3_packets.s; this file targets HVX surface coverage.
//
// Assembled with:
//   llvm-mc --triple=hexagon-unknown-unknown -mhvx -filetype=obj \
//       m3c_hvx.s -o m3c_hvx.o
//
// Disassembled with:
//   llvm-objdump --triple=hexagon-unknown-unknown \
//       --mcpu=hexagonv66 --mattr=+hvxv66,+hvx-length128b -d m3c_hvx.o

	.text
	.global _start
_start:
	// vector load / store
	{ v0 = vmem(r0+#0) }
	{ vmem(r0+#0) = v0 }
	{ v1 = vmemu(r1+#0) }
	{ vmemu(r1+#0) = v1 }

	// vector arithmetic (element-typed)
	{ v2.w = vadd(v0.w, v1.w) }
	{ v3.h = vadd(v0.h, v1.h) }
	{ v4.b = vadd(v0.b, v1.b) }
	{ v5.w = vsub(v0.w, v1.w) }
	{ v6 = vand(v0, v1) }
	{ v7 = vor (v0, v1) }
	{ v8 = vxor(v0, v1) }
	{ v9 = vnot(v0) }

	// vector compare into Q
	{ q0 = vcmp.eq(v0.w, v1.w) }
	{ q1 = vcmp.gt(v0.h, v1.h) }
	{ q2 = vcmp.gt(v0.uw, v1.uw) }

	// vector mux
	{ v10 = vmux(q0, v0, v1) }

	// vector shifts + multiplies
	{ v11.w = vasl(v0.w, r0) }
	{ v12.h = vmpyi(v0.h, v1.h) }
	{ v13 = vsplat(r0) }
