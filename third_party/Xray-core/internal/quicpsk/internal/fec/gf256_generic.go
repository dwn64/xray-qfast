//go:build (!amd64 && !arm64) || purego

package fec

func gfMulAddSIMD(dst, src []byte, c byte) int { return 0 }
func gfScaleSIMD(dst []byte, c byte) int       { return 0 }
