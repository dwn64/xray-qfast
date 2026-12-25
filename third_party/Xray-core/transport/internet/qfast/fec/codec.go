package fec

import (
	"crypto/subtle"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/klauspost/reedsolomon"
)

const (
	gsoPoolCap    = 68 * 1024
	maxTXPktBatch = 192
)

type rsEntry struct {
	enc reedsolomon.Encoder
	mat [MaxParityShards][MaxDataShards]byte
}

var (
	rsCacheMu  sync.Mutex
	rsCache    [MaxDataShards + 1][MaxParityShards + 1]atomic.Pointer[rsEntry]
	shardPool  = newBytePool(MaxShardBufSize)
	wirePool   = newBytePool(HeaderSize + MaxShardBufSize)
	gsoPool    = newBytePool(gsoPoolCap)
	rsWorkPool = sync.Pool{New: func() any { return new([MaxTotalShards][]byte) }}
	txPktsPool = sync.Pool{New: func() any { return new([maxTXPktBatch]txPacketIov) }}

	gfInv    [256]byte
	gfMulTbl [256][256]byte
)

func init() {
	// GF(2^8) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d),
	// matching github.com/klauspost/reedsolomon's exact field arithmetic.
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
	}
}

func gfMul(a, b byte) byte { return gfMulTbl[a][b] }

func gfScale(dst, src []byte, c byte) {
	switch c {
	case 0:
		clear(dst[:len(src)])
	case 1:
		copy(dst, src)
	default:
		row := &gfMulTbl[c]
		n := len(src)
		i := 0
		for ; i+8 <= n; i += 8 {
			s0, s1, s2, s3 := src[i], src[i+1], src[i+2], src[i+3]
			s4, s5, s6, s7 := src[i+4], src[i+5], src[i+6], src[i+7]
			dst[i], dst[i+1], dst[i+2], dst[i+3] = row[s0], row[s1], row[s2], row[s3]
			dst[i+4], dst[i+5], dst[i+6], dst[i+7] = row[s4], row[s5], row[s6], row[s7]
		}
		for ; i < n; i++ {
			dst[i] = row[src[i]]
		}
	}
}

func gfLinComb2(dst, s0 []byte, c0 byte, s1 []byte, c1 byte) {
	if c0 == 0 {
		gfScale(dst, s1, c1)
		return
	}
	if c1 == 0 {
		gfScale(dst, s0, c0)
		return
	}
	r0, r1 := &gfMulTbl[c0], &gfMulTbl[c1]
	n := len(s0)
	i := 0
	for ; i+8 <= n; i += 8 {
		dst[i] = r0[s0[i]] ^ r1[s1[i]]
		dst[i+1] = r0[s0[i+1]] ^ r1[s1[i+1]]
		dst[i+2] = r0[s0[i+2]] ^ r1[s1[i+2]]
		dst[i+3] = r0[s0[i+3]] ^ r1[s1[i+3]]
		dst[i+4] = r0[s0[i+4]] ^ r1[s1[i+4]]
		dst[i+5] = r0[s0[i+5]] ^ r1[s1[i+5]]
		dst[i+6] = r0[s0[i+6]] ^ r1[s1[i+6]]
		dst[i+7] = r0[s0[i+7]] ^ r1[s1[i+7]]
	}
	for ; i < n; i++ {
		dst[i] = r0[s0[i]] ^ r1[s1[i]]
	}
}

type bytePool struct {
	pool sync.Pool
	cap  int
}

func newBytePool(size int) *bytePool {
	return &bytePool{
		cap: size,
		pool: sync.Pool{New: func() any {
			b := make([]byte, size)
			return &b
		}},
	}
}

func (p *bytePool) get(n int) *[]byte {
	bp := p.pool.Get().(*[]byte)
	if cap(*bp) < n {
		p.put(bp)
		b := make([]byte, n)
		return &b
	}
	*bp = (*bp)[:n]
	return bp
}

func (p *bytePool) put(bp *[]byte) {
	if bp != nil && cap(*bp) >= p.cap && cap(*bp) <= p.cap*2 {
		*bp = (*bp)[:cap(*bp)]
		p.pool.Put(bp)
	}
}

func getRSEntry(d, p int) (*rsEntry, error) {
	if d <= 0 || d > MaxDataShards || p <= 0 || p > MaxParityShards || d+p > MaxTotalShards {
		return nil, errors.New("fec: shard dimensions out of bounds")
	}
	if ptr := rsCache[d][p].Load(); ptr != nil {
		return ptr, nil
	}
	created, err := reedsolomon.New(d, p, reedsolomon.WithMaxGoroutines(1))
	if err != nil {
		return nil, err
	}
	entry := &rsEntry{enc: created}
	// Extract the exact P x D generator submatrix directly from created.Encode on 1-byte basis vectors.
	var basisBuf [MaxTotalShards]byte
	var basisSlices [MaxTotalShards][]byte
	for k := range d + p {
		basisSlices[k] = basisBuf[k : k+1]
	}
	for col := range d {
		clear(basisBuf[:d+p])
		basisBuf[col] = 1
		if err := created.Encode(basisSlices[:d+p]); err != nil {
			return nil, err
		}
		for row := range p {
			entry.mat[row][col] = basisBuf[d+row]
		}
	}
	rsCacheMu.Lock()
	defer rsCacheMu.Unlock()
	if ptr := rsCache[d][p].Load(); ptr != nil {
		return ptr, nil
	}
	rsCache[d][p].Store(entry)
	return entry, nil
}

func getRSEncoder(d, p int) (reedsolomon.Encoder, error) {
	ent, err := getRSEntry(d, p)
	if err != nil {
		return nil, err
	}
	return ent.enc, nil
}

// encodeParityIncremental streams deferred/buffered data shards one by one through a single
// L1-resident stack buffer into paritySlices via SIMD EncodeIdx (zero allocations for P <= 3).
func encodeParityIncremental(dg *detachedParityGroup, pSlice []byte) error {
	d, p, shardSize := dg.actualD, dg.actualP, dg.shardSize
	if d == 1 {
		var one [MaxShardBufSize]byte
		var src []byte
		if dg.shards[0] != nil {
			buf := (*dg.shards[0])[:shardSize]
			clear(buf[dg.lens[0]:shardSize])
			src = buf
		} else {
			slen := encodeDataShard(one[:], dg.rawSegs[0])
			clear(one[slen:shardSize])
			src = one[:shardSize]
		}
		for j := range p {
			copy(pSlice[j*shardSize:(j+1)*shardSize], src)
		}
		return nil
	}
	ent, err := getRSEntry(d, p)
	if err != nil {
		return err
	}
	clear(pSlice[:p*shardSize])
	var parArr [3][]byte
	par := parArr[:p]
	for j := range p {
		par[j] = pSlice[j*shardSize : (j+1)*shardSize]
	}
	var one [MaxShardBufSize]byte
	for i := range d {
		var dataSlice []byte
		if dg.shards[i] != nil {
			buf := (*dg.shards[i])[:shardSize]
			clear(buf[dg.lens[i]:shardSize])
			dataSlice = buf
		} else {
			slen := encodeDataShard(one[:], dg.rawSegs[i])
			clear(one[slen:shardSize])
			dataSlice = one[:shardSize]
		}
		if err := ent.enc.EncodeIdx(dataSlice, i, par); err != nil {
			return err
		}
	}
	return nil
}

// encodeParity computes p parity shards using fast copy (d=1), SIMD XOR (p=1), or cached RS.
func encodeParity(shards [][]byte, d, p, shardSize int) error {
	switch {
	case p == 0 || d == 0:
		return nil
	case d == 1:
		for i := range p {
			copy(shards[1+i][:shardSize], shards[0][:shardSize])
		}
		return nil
	case p == 1:
		dst := shards[d][:shardSize]
		copy(dst, shards[0][:shardSize])
		for i := 1; i < d; i++ {
			subtle.XORBytes(dst, dst, shards[i][:shardSize])
		}
		return nil
	}
	enc, err := getRSEncoder(d, p)
	if err != nil {
		return err
	}
	return enc.Encode(shards)
}

// reconstructDataPooled recovers missing data shards into pooled buffers returned via outBufs.
func reconstructDataPooled(shards [][]byte, d, p, shardSize int, outBufs *[MaxDataShards]*[]byte) (int, error) {
	if d == 1 {
		for i := range d + p {
			if shards[i] != nil {
				shards[0] = shards[i][:shardSize]
				return 0, nil
			}
		}
		return 0, reedsolomon.ErrTooFewShards
	}
	if p == 1 {
		missing := -1
		for i := range d {
			if shards[i] == nil {
				if missing >= 0 {
					return 0, reedsolomon.ErrTooFewShards
				}
				missing = i
			}
		}
		if missing < 0 {
			return 0, nil
		}
		if shards[d] == nil {
			return 0, reedsolomon.ErrTooFewShards
		}
		dst := shards[d][:shardSize]
		for i := range d {
			if i != missing {
				subtle.XORBytes(dst, dst, shards[i][:shardSize])
			}
		}
		shards[missing] = dst
		return 0, nil
	}
	ent, err := getRSEntry(d, p)
	if err != nil {
		return 0, err
	}
	nMissing := 0
	var idxs [MaxDataShards]int
	for i := range d {
		if shards[i] == nil {
			idxs[nMissing] = i
			nMissing++
		}
	}
	if nMissing == 0 {
		return 0, nil
	}
	availPar := 0
	var pRows [MaxParityShards]int
	for j := range p {
		if len(shards[d+j]) >= shardSize {
			pRows[availPar] = j
			availPar++
		}
	}
	if availPar < nMissing {
		return 0, reedsolomon.ErrTooFewShards
	}

	// Zero-allocation closed-form GF(2^8) solver for 1 or 2 missing data shards (>95% of loss events):
	// avoids ReconstructData's per-recovery submatrix heap allocations and O(D^3) Gaussian elimination
	// by running one zero-alloc SIMD Encode with missing data shards zeroed, then inverting 1x1 or 2x2.
	if nMissing == 1 {
		m0, pj := idxs[0], pRows[0]
		if c := ent.mat[pj][m0]; c != 0 {
			sb := shardPool.get(shardSize)
			outSlice := (*sb)[:shardSize]
			tmpParBuf := getParityBuf(p * shardSize)
			tmpParSlice := (*tmpParBuf)[:p*shardSize]
			tmpWork := rsWorkPool.Get().(*[MaxTotalShards][]byte)
			var encErr error
			if p <= 3 {
				clear(tmpParSlice)
				for j := range p {
					tmpWork[j] = tmpParSlice[j*shardSize : (j+1)*shardSize]
				}
				par := tmpWork[:p]
				for i := range d {
					if i != m0 {
						if encErr = ent.enc.EncodeIdx(shards[i][:shardSize], i, par); encErr != nil {
							break
						}
					}
				}
				if encErr == nil {
					delta := par[pj]
					subtle.XORBytes(delta, shards[d+pj][:shardSize], delta)
					gfScale(outSlice, delta, gfInv[c])
				}
			} else {
				clear(outSlice)
				for i := range d {
					if i == m0 {
						tmpWork[i] = outSlice
					} else {
						tmpWork[i] = shards[i][:shardSize]
					}
				}
				for j := range p {
					tmpWork[d+j] = tmpParSlice[j*shardSize : (j+1)*shardSize]
				}
				if encErr = ent.enc.Encode(tmpWork[:d+p]); encErr == nil {
					delta := tmpWork[d+pj]
					subtle.XORBytes(delta, shards[d+pj][:shardSize], delta)
					gfScale(outSlice, delta, gfInv[c])
				}
			}
			clear(tmpWork[:d+p])
			rsWorkPool.Put(tmpWork)
			putParityBuf(tmpParBuf)
			if encErr == nil {
				shards[m0], outBufs[0] = outSlice, sb
				return 1, nil
			}
			shardPool.put(sb)
		}
	} else if nMissing == 2 {
		m0, m1 := idxs[0], idxs[1]
		p0, p1 := pRows[0], pRows[1]
		a, b := ent.mat[p0][m0], ent.mat[p0][m1]
		c, dCoef := ent.mat[p1][m0], ent.mat[p1][m1]
		if det := gfMul(a, dCoef) ^ gfMul(b, c); det != 0 {
			sb0, sb1 := shardPool.get(shardSize), shardPool.get(shardSize)
			z0, z1 := (*sb0)[:shardSize], (*sb1)[:shardSize]
			tmpParBuf := getParityBuf(p * shardSize)
			tmpParSlice := (*tmpParBuf)[:p*shardSize]
			tmpWork := rsWorkPool.Get().(*[MaxTotalShards][]byte)
			var encErr error
			var delta0, delta1 []byte
			if p <= 3 {
				clear(tmpParSlice)
				for j := range p {
					tmpWork[j] = tmpParSlice[j*shardSize : (j+1)*shardSize]
				}
				par := tmpWork[:p]
				for i := range d {
					if i != m0 && i != m1 {
						if encErr = ent.enc.EncodeIdx(shards[i][:shardSize], i, par); encErr != nil {
							break
						}
					}
				}
				delta0, delta1 = par[p0], par[p1]
			} else {
				clear(z0)
				clear(z1)
				for i := range d {
					switch i {
					case m0:
						tmpWork[i] = z0
					case m1:
						tmpWork[i] = z1
					default:
						tmpWork[i] = shards[i][:shardSize]
					}
				}
				for j := range p {
					tmpWork[d+j] = tmpParSlice[j*shardSize : (j+1)*shardSize]
				}
				encErr = ent.enc.Encode(tmpWork[:d+p])
				delta0, delta1 = tmpWork[d+p0], tmpWork[d+p1]
			}
			if encErr == nil {
				subtle.XORBytes(delta0, shards[d+p0][:shardSize], delta0)
				subtle.XORBytes(delta1, shards[d+p1][:shardSize], delta1)
				invDet := gfInv[det]
				// Cramer's rule in GF(2^8): [a b; c d]^-1 = invDet * [d b; c a].
				gfLinComb2(z0, delta0, gfMul(dCoef, invDet), delta1, gfMul(b, invDet))
				gfLinComb2(z1, delta0, gfMul(c, invDet), delta1, gfMul(a, invDet))
				shards[m0], shards[m1] = z0, z1
				outBufs[0], outBufs[1] = sb0, sb1
				clear(tmpWork[:d+p])
				rsWorkPool.Put(tmpWork)
				putParityBuf(tmpParBuf)
				return 2, nil
			}
			clear(tmpWork[:d+p])
			rsWorkPool.Put(tmpWork)
			putParityBuf(tmpParBuf)
			shardPool.put(sb0)
			shardPool.put(sb1)
		}
	}

	nPooled := 0
	for k := range nMissing {
		i := idxs[k]
		sb := shardPool.get(shardSize)
		shards[i], outBufs[nPooled] = (*sb)[:0], sb
		nPooled++
	}
	if err := ent.enc.ReconstructData(shards); err != nil {
		for k := range nPooled {
			shardPool.put(outBufs[k])
			shards[idxs[k]], outBufs[k] = nil, nil
		}
		return 0, err
	}
	return nPooled, nil
}
