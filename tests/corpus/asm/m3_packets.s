// M3 packet corpus -- multi-slot packets that exercise the packet-atomic
// shadow-register semantics (M3a spike, M3b rollout).
//
// In Hexagon a multi-slot packet executes all slots in parallel using
// pre-packet register values; the analyzer's commit pass at parse=11 is
// expected to emit `R = sR` writes for each slot.

	.text
	.global _start
_start:
	// 2-slot: intra-packet read-after-write. Slot 1 must see the
	// pre-packet R0, not the R0 computed in slot 0.
	{ r0 = add(r1, r2)
	  r3 = r0 }

	// 3-slot ALU packet.
	{ r4 = add(r5, r6)
	  r7 = sub(r8, r9)
	  r10 = and(r11, r12) }

	// Mixed packet: ALU + load (parallel commit semantics).
	{ r13 = add(r14, r15)
	  r16 = memw(r17+#0) }

	// Mixed packet: ALU + store.
	{ r18 = add(r19, r20)
	  memw(r21+#4) = r22 }

	// 4-slot packet, the canonical maximum.
	{ r23 = add(r24, r25)
	  r26 = sub(r27, r28)
	  r29 = and(r30, r31)
	  r0 = or(r1, r2) }
