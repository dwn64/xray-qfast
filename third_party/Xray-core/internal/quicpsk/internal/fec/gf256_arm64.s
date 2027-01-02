//go:build arm64 && !purego

#include "textflag.h"

// func gfMulAddNEON(dst, src *byte, n int, tbl *byte)
// Processes 16 bytes/iteration using ARM64 NEON VTBL 4-bit split-nibble GF(2^8) multiplication.
TEXT ·gfMulAddNEON(SB), NOSPLIT, $0-32
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD n+16(FP), R2
	MOVD tbl+24(FP), R3

	LSR  $4, R2, R2
	CBZ  R2, done

	VLD1  (R3), [V0.B16]  // loTbl
	ADD   $16, R3, R4
	VLD1  (R4), [V1.B16]  // hiTbl
	VMOVI $0x0f, V2.B16   // nibble mask 0x0f

loop:
	VLD1.P 16(R1), [V3.B16]
	VAND   V3.B16, V2.B16, V4.B16   // lo = src & 0x0f
	VUSHR  $4, V3.B16, V5.B16       // hi = src >> 4
	VTBL   V4.B16, [V0.B16], V4.B16 // loProd = loTbl[lo]
	VTBL   V5.B16, [V1.B16], V5.B16 // hiProd = hiTbl[hi]
	VEOR   V4.B16, V5.B16, V4.B16   // prod = loProd ^ hiProd
	VLD1   (R0), [V6.B16]
	VEOR   V6.B16, V4.B16, V4.B16
	VST1.P [V4.B16], 16(R0)

	SUBS $1, R2, R2
	BNE  loop

done:
	RET

// func gfScaleNEON(dst *byte, n int, tbl *byte)
TEXT ·gfScaleNEON(SB), NOSPLIT, $0-24
	MOVD dst+0(FP), R0
	MOVD n+8(FP), R2
	MOVD tbl+16(FP), R3

	LSR  $4, R2, R2
	CBZ  R2, done

	VLD1  (R3), [V0.B16]  // loTbl
	ADD   $16, R3, R4
	VLD1  (R4), [V1.B16]  // hiTbl
	VMOVI $0x0f, V2.B16   // nibble mask 0x0f

loop:
	VLD1   (R0), [V3.B16]
	VAND   V3.B16, V2.B16, V4.B16
	VUSHR  $4, V3.B16, V5.B16
	VTBL   V4.B16, [V0.B16], V4.B16
	VTBL   V5.B16, [V1.B16], V5.B16
	VEOR   V4.B16, V5.B16, V4.B16
	VST1.P [V4.B16], 16(R0)

	SUBS $1, R2, R2
	BNE  loop

done:
	RET
