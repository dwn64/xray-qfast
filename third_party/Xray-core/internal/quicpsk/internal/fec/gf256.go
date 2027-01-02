package fec

import "crypto/subtle"

var (
	gfInv      [256]byte
	gfMulTbl   [256][256]byte
	gfSplitTbl [256][32]byte // [0:16] = c * (0..15), [16:32] = c * ((0..15)<<4) for SIMD PSHUFB/VTBL
)

func init() {
	// GF(2^8) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
	var expTbl [512]byte
	var logTbl [256]int
	x := 1
	for i := range 255 {
		expTbl[i] = byte(x)
		expTbl[i+255] = byte(x)
		logTbl[x] = i
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for a := 1; a < 256; a++ {
		la := logTbl[a]
		gfInv[a] = expTbl[255-la]
		for b := 1; b < 256; b++ {
			gfMulTbl[a][b] = expTbl[la+logTbl[b]]
		}
		for nib := range 16 {
			gfSplitTbl[a][nib] = gfMulTbl[a][nib]
			gfSplitTbl[a][16+nib] = gfMulTbl[a][nib<<4]
		}
	}
}

func gfMul(a, b byte) byte { return gfMulTbl[a][b] }

// coeffFor returns a deterministic non-zero Extended-Cauchy GF(2^8) coefficient.
//   - seed == 0: returns 1 (pure SIMD XOR fast path, mathematically equivalent to y = infinity).
//   - seed in 1..127: returns 1 / (x_i ^ y_j) where x_i = symID & 0x7F in [0..127] and
//     y_j = 0x80 | ((seed-1) & 0x7F) in [128..255].
//
// Because x_i and y_j lie in disjoint halves of GF(2^8), every k x k submatrix across
// any <= 128 consecutive symbols and distinct seeds in 0..127 is strictly MDS (100% invertible).
func coeffFor(seed uint16, symID uint64) byte {
	s := seed & 0x7F
	if s == 0 {
		return 1
	}
	xi := byte(symID & 0x7F)
	yj := byte(0x80) | byte(s-1)
	return gfInv[xi^yj]
}

// gfMulAdd computes dst[i] ^= gfMul(src[i], c) for i in 0..len(src)-1.
func gfMulAdd(dst, src []byte, c byte) {
	n := len(src)
	if c == 0 || n == 0 {
		return
	}
	if c == 1 {
		subtle.XORBytes(dst[:n], dst[:n], src)
		return
	}
	done := gfMulAddSIMD(dst[:n], src, c)
	if done < n {
		gfMulAddScalar(dst[done:n], src[done:n], c)
	}
}

func gfMulAddScalar(dst, src []byte, c byte) {
	row := &gfMulTbl[c]
	n := len(src)
	i := 0
	for ; i+8 <= n; i += 8 {
		dst[i] ^= row[src[i]]
		dst[i+1] ^= row[src[i+1]]
		dst[i+2] ^= row[src[i+2]]
		dst[i+3] ^= row[src[i+3]]
		dst[i+4] ^= row[src[i+4]]
		dst[i+5] ^= row[src[i+5]]
		dst[i+6] ^= row[src[i+6]]
		dst[i+7] ^= row[src[i+7]]
	}
	for ; i < n; i++ {
		dst[i] ^= row[src[i]]
	}
}

// gfScaleInPlace computes dst[i] = gfMul(dst[i], c) in place.
func gfScaleInPlace(dst []byte, c byte) {
	switch c {
	case 0:
		clear(dst)
	case 1:
		return
	default:
		n := len(dst)
		if n == 0 {
			return
		}
		done := gfScaleSIMD(dst, c)
		if done < n {
			gfScaleScalar(dst[done:], c)
		}
	}
}

func gfScaleScalar(dst []byte, c byte) {
	row := &gfMulTbl[c]
	n := len(dst)
	i := 0
	for ; i+8 <= n; i += 8 {
		dst[i] = row[dst[i]]
		dst[i+1] = row[dst[i+1]]
		dst[i+2] = row[dst[i+2]]
		dst[i+3] = row[dst[i+3]]
		dst[i+4] = row[dst[i+4]]
		dst[i+5] = row[dst[i+5]]
		dst[i+6] = row[dst[i+6]]
		dst[i+7] = row[dst[i+7]]
	}
	for ; i < n; i++ {
		dst[i] = row[dst[i]]
	}
}
