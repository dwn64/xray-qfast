//go:build arm64 && !purego

package fec

//go:noescape
func gfMulAddNEON(dst, src *byte, n int, tbl *byte)

//go:noescape
func gfScaleNEON(dst *byte, n int, tbl *byte)

func gfMulAddSIMD(dst, src []byte, c byte) int {
	n := len(src)
	if n >= 16 {
		chunks := n &^ 15
		gfMulAddNEON(&dst[0], &src[0], chunks, &gfSplitTbl[c][0])
		return chunks
	}
	return 0
}

func gfScaleSIMD(dst []byte, c byte) int {
	n := len(dst)
	if n >= 16 {
		chunks := n &^ 15
		gfScaleNEON(&dst[0], chunks, &gfSplitTbl[c][0])
		return chunks
	}
	return 0
}
