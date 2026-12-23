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

var (
	rsCacheMu  sync.Mutex
	rsCache    [MaxDataShards + 1][MaxParityShards + 1]atomic.Pointer[reedsolomon.Encoder]
	shardPool  = newBytePool(MaxShardBufSize)
	wirePool   = newBytePool(HeaderSize + MaxShardBufSize)
	gsoPool    = newBytePool(gsoPoolCap)
	rsWorkPool = sync.Pool{New: func() any { return new([MaxTotalShards][]byte) }}
	txPktsPool = sync.Pool{New: func() any { return new([maxTXPktBatch]txPacketIov) }}
)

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

func getRSEncoder(d, p int) (reedsolomon.Encoder, error) {
	if d <= 0 || d > MaxDataShards || p <= 0 || p > MaxParityShards || d+p > MaxTotalShards {
		return nil, errors.New("fec: shard dimensions out of bounds")
	}
	if ptr := rsCache[d][p].Load(); ptr != nil {
		return *ptr, nil
	}
	created, err := reedsolomon.New(d, p, reedsolomon.WithMaxGoroutines(1))
	if err != nil {
		return nil, err
	}
	rsCacheMu.Lock()
	defer rsCacheMu.Unlock()
	if ptr := rsCache[d][p].Load(); ptr != nil {
		return *ptr, nil
	}
	rsCache[d][p].Store(&created)
	return created, nil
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
	enc, err := getRSEncoder(d, p)
	if err != nil {
		return 0, err
	}
	nPooled := 0
	var idxs [MaxDataShards]int
	for i := range d {
		if shards[i] == nil {
			sb := shardPool.get(shardSize)
			shards[i], outBufs[nPooled], idxs[nPooled] = (*sb)[:0], sb, i
			nPooled++
		}
	}
	if err := enc.ReconstructData(shards); err != nil {
		for k := range nPooled {
			shardPool.put(outBufs[k])
			shards[idxs[k]], outBufs[k] = nil, nil
		}
		return 0, err
	}
	return nPooled, nil
}
