//go:build amd64 && !purego

#include "textflag.h"

// func gfMulAddAVX2(dst, src *byte, n int, tbl *byte)
// Processes 32 bytes/iteration using 4-bit split-nibble VPSHUFB GF(2^8) multiplication.
TEXT ·gfMulAddAVX2(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ tbl+24(FP), DX

	SHRQ $5, CX
	JZ   done

	VBROADCASTI128 0(DX), Y0  // loTbl
	VBROADCASTI128 16(DX), Y1 // hiTbl
	MOVL           $0x0f0f0f0f, AX
	MOVD           AX, X2
	VPBROADCASTD   X2, Y2 // nibble mask 0x0f

loop:
	VMOVDQU (SI), Y3
	VPAND   Y3, Y2, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y5, Y2, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4
	VMOVDQU (DI), Y6
	VPXOR   Y6, Y4, Y4
	VMOVDQU Y4, (DI)

	ADDQ $32, SI
	ADDQ $32, DI
	DECQ CX
	JNZ  loop

	VZEROUPPER

done:
	RET

// func gfScaleAVX2(dst *byte, n int, tbl *byte)
TEXT ·gfScaleAVX2(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ n+8(FP), CX
	MOVQ tbl+16(FP), DX

	SHRQ $5, CX
	JZ   done

	VBROADCASTI128 0(DX), Y0  // loTbl
	VBROADCASTI128 16(DX), Y1 // hiTbl
	MOVL           $0x0f0f0f0f, AX
	MOVD           AX, X2
	VPBROADCASTD   X2, Y2 // nibble mask 0x0f

loop:
	VMOVDQU (DI), Y3
	VPAND   Y3, Y2, Y4
	VPSRLW  $4, Y3, Y5
	VPAND   Y5, Y2, Y5
	VPSHUFB Y4, Y0, Y4
	VPSHUFB Y5, Y1, Y5
	VPXOR   Y4, Y5, Y4
	VMOVDQU Y4, (DI)

	ADDQ $32, DI
	DECQ CX
	JNZ  loop

	VZEROUPPER

done:
	RET

// func gfMulAddSSSE3(dst, src *byte, n int, tbl *byte)
// Processes 16 bytes/iteration using SSSE3 PSHUFB.
TEXT ·gfMulAddSSSE3(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), CX
	MOVQ tbl+24(FP), DX

	SHRQ $4, CX
	JZ   done

	MOVOU  0(DX), X0  // loTbl
	MOVOU  16(DX), X1 // hiTbl
	MOVL   $0x0f0f0f0f, AX
	MOVD   AX, X2
	PSHUFD $0, X2, X2 // nibble mask 0x0f

loop:
	MOVOU  (SI), X3
	MOVOU  X3, X4
	PAND   X2, X4 // lo = src & 0x0f
	PSRLW  $4, X3
	PAND   X2, X3 // hi = (src >> 4) & 0x0f
	MOVOU  X0, X5
	PSHUFB X4, X5 // loProd = loTbl[lo]
	MOVOU  X1, X6
	PSHUFB X3, X6 // hiProd = hiTbl[hi]
	PXOR   X6, X5
	MOVOU  (DI), X7
	PXOR   X7, X5
	MOVOU  X5, (DI)

	ADDQ $16, SI
	ADDQ $16, DI
	DECQ CX
	JNZ  loop

done:
	RET

// func gfScaleSSSE3(dst *byte, n int, tbl *byte)
TEXT ·gfScaleSSSE3(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ n+8(FP), CX
	MOVQ tbl+16(FP), DX

	SHRQ $4, CX
	JZ   done

	MOVOU  0(DX), X0  // loTbl
	MOVOU  16(DX), X1 // hiTbl
	MOVL   $0x0f0f0f0f, AX
	MOVD   AX, X2
	PSHUFD $0, X2, X2 // nibble mask 0x0f

loop:
	MOVOU  (DI), X3
	MOVOU  X3, X4
	PAND   X2, X4 // lo = dst & 0x0f
	PSRLW  $4, X3
	PAND   X2, X3 // hi = (dst >> 4) & 0x0f
	MOVOU  X0, X5
	PSHUFB X4, X5
	MOVOU  X1, X6
	PSHUFB X3, X6
	PXOR   X6, X5
	MOVOU  X5, (DI)

	ADDQ $16, DI
	DECQ CX
	JNZ  loop

done:
	RET
