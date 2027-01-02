//go:build amd64 && !purego

package fec

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

func TestGF256AMD64ExplicitAVX2AndSSSE3Kernels(t *testing.T) {
	rng := rand.New(rand.NewPCG(1337, 7331))
	src := make([]byte, 1504)
	dst0 := make([]byte, 1504)
	for i := range src {
		src[i] = byte(rng.Uint32())
		dst0[i] = byte(rng.Uint32())
	}

	got := make([]byte, 1504)
	want := make([]byte, 1504)

	for c := 2; c < 256; c++ {
		cb := byte(c)
		// Test SSSE3 directly if supported.
		if hasSSSE3 {
			for _, n := range []int{16, 32, 48, 1200, 1456} {
				copy(got[:n], dst0[:n])
				copy(want[:n], dst0[:n])
				gfMulAddSSSE3(&got[0], &src[0], n, &gfSplitTbl[cb][0])
				gfMulAddScalar(want[:n], src[:n], cb)
				if !bytes.Equal(got[:n], want[:n]) {
					t.Fatalf("gfMulAddSSSE3 mismatch c=%d n=%d", c, n)
				}

				copy(got[:n], dst0[:n])
				copy(want[:n], dst0[:n])
				gfScaleSSSE3(&got[0], n, &gfSplitTbl[cb][0])
				gfScaleScalar(want[:n], cb)
				if !bytes.Equal(got[:n], want[:n]) {
					t.Fatalf("gfScaleSSSE3 mismatch c=%d n=%d", c, n)
				}
			}
		}
		// Test AVX2 directly if supported.
		if hasAVX2 {
			for _, n := range []int{32, 64, 96, 1216, 1472} {
				copy(got[:n], dst0[:n])
				copy(want[:n], dst0[:n])
				gfMulAddAVX2(&got[0], &src[0], n, &gfSplitTbl[cb][0])
				gfMulAddScalar(want[:n], src[:n], cb)
				if !bytes.Equal(got[:n], want[:n]) {
					t.Fatalf("gfMulAddAVX2 mismatch c=%d n=%d", c, n)
				}

				copy(got[:n], dst0[:n])
				copy(want[:n], dst0[:n])
				gfScaleAVX2(&got[0], n, &gfSplitTbl[cb][0])
				gfScaleScalar(want[:n], cb)
				if !bytes.Equal(got[:n], want[:n]) {
					t.Fatalf("gfScaleAVX2 mismatch c=%d n=%d", c, n)
				}
			}
		}
	}
	t.Logf("amd64 SIMD verified: hasAVX2=%v hasSSSE3=%v", hasAVX2, hasSSSE3)
}
