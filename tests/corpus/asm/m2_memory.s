// M2 memory corpus -- load/store with immediate offsets plus the locked +
// release-store atomic variants (hexagon_memory.sinc).
//
// Constructors exercised:
//   L2_loadri_io / L2_loadrh_io / L2_loadruh_io / L2_loadrb_io / L2_loadrub_io
//   S2_storeri_io / S2_storerh_io / S2_storerb_io
//   L4_loadw_locked / S4_storew_rl_at_io

	.text
	.global _start
_start:
	{ r0 = memw(r1+#0) }
	{ r2 = memw(r3+#16) }
	{ r4 = memh(r5+#8) }
	{ r6 = memuh(r7+#10) }
	{ r8 = memb(r9+#1) }
	{ r10 = memub(r11+#2) }
	{ memw(r12+#0) = r13 }
	{ memw(r14+#4) = r15 }
	{ memh(r16+#6) = r17 }
	{ memb(r18+#3) = r19 }
	{ r20 = memw_locked(r21) }
	{ memw_rl(r22):at = r23 }
