//go:build amd64 && !purego

package fec

import "github.com/klauspost/cpuid/v2"

var (
	hasAVX2  = cpuid.CPU.Has(cpuid.AVX2)
	hasSSSE3 = cpuid.CPU.Has(cpuid.SSSE3)
)

//go:noescape
func gfMulAddAVX2(dst, src *byte, n int, tbl *byte)

//go:noescape
func gfScaleAVX2(dst *byte, n int, tbl *byte)

//go:noescape
func gfMulAddSSSE3(dst, src *byte, n int, tbl *byte)

//go:noescape
func gfScaleSSSE3(dst *byte, n int, tbl *byte)

func gfMulAddSIMD(dst, src []byte, c byte) int {
	n := len(src)
	if hasAVX2 && n >= 32 {
		chunks := n &^ 31
		gfMulAddAVX2(&dst[0], &src[0], chunks, &gfSplitTbl[c][0])
		return chunks
	}
	if hasSSSE3 && n >= 16 {
		chunks := n &^ 15
		gfMulAddSSSE3(&dst[0], &src[0], chunks, &gfSplitTbl[c][0])
		return chunks
	}
	return 0
}

func gfScaleSIMD(dst []byte, c byte) int {
	n := len(dst)
	if hasAVX2 && n >= 32 {
		chunks := n &^ 31
		gfScaleAVX2(&dst[0], chunks, &gfSplitTbl[c][0])
		return chunks
	}
	if hasSSSE3 && n >= 16 {
		chunks := n &^ 15
		gfScaleSSSE3(&dst[0], chunks, &gfSplitTbl[c][0])
		return chunks
	}
	return 0
}
