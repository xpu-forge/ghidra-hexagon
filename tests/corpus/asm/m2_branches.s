// M2 branches corpus -- unconditional + predicated jumps + call variants
// (hexagon_flow.sinc).
//
// Constructors exercised:
//   J2_jump / J2_jumpr / J2_call / J2_callr
//   J2_jumpt / J2_jumpf  (no-hint and with .t / .nt hint)
//   J2_jumptnewpt / J2_jumpfnewpt (.new predicate-source)
//   J2_trap0

	.text
	.global _start
_start:
	{ jump .Ltarget }
	{ call .Lsub }
	{ jumpr r31 }
	{ callr r0 }
	{ if (p0) jump:nt .Ltarget }
	{ if (!p0) jump:nt .Ltarget }
	{ if (p1) jump:t .Ltarget }
	{ if (!p1) jump:t .Ltarget }
	// .new requires the predicate to be produced earlier in the same
	// packet; pair the predicated jump with a cmp that produces p2.
	{ p2 = cmp.eq(r0, r1)
	  if (p2.new) jump:t .Ltarget }
	{ p2 = cmp.eq(r0, r1)
	  if (!p2.new) jump:t .Ltarget }
	{ trap0(#0) }

.Lsub:
	{ jumpr r31 }

.Ltarget:
	{ r0 = add(r1, r2) }
