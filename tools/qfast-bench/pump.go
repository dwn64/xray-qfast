package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Minimal zero-dependency TCP/SOCKS5 traffic pump for tools/qfast-bench/bench.sh.
// Modes:
//   - server: accepts 1-byte header ('D'=download source, 'U'=upload sink, 'P'=1B RTT echo)
//   - client: connects through a local SOCKS5 proxy and reports "<avgMbps> <steadyMbps> <pingP50ms>"
//   - raw:    connects directly to server ('D') to generate competing native TCP CUBIC cross-traffic
func runServer(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", addr, err)
		os.Exit(1)
	}
	buf := make([]byte, 256*1024)
	for i := range buf {
		buf[i] = byte(i*31 + 7)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var hdr [1]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			switch hdr[0] {
			case 'D':
				for {
					if _, err := conn.Write(buf); err != nil {
						return
					}
				}
			case 'U':
				_, _ = io.CopyBuffer(io.Discard, conn, make([]byte, 256*1024))
			case 'P':
				var b [1]byte
				for {
					if _, err := io.ReadFull(conn, b[:]); err != nil {
						return
					}
					if _, err := conn.Write(b[:]); err != nil {
						return
					}
				}
			}
		}(c)
	}
}

func dialSocks(proxyAddr, targetIP string, targetPort uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		c.Close()
		return nil, err
	}
	var r1 [2]byte
	if _, err := io.ReadFull(c, r1[:]); err != nil || r1[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks auth failed: %v %v", err, r1)
	}
	ip := net.ParseIP(targetIP)
	var req []byte
	if ip4 := ip.To4(); ip4 != nil {
		req = make([]byte, 10)
		req[0], req[1], req[2], req[3] = 5, 1, 0, 1
		copy(req[4:8], ip4)
		binary.BigEndian.PutUint16(req[8:10], targetPort)
	} else if ip16 := ip.To16(); ip16 != nil {
		req = make([]byte, 22)
		req[0], req[1], req[2], req[3] = 5, 1, 0, 4
		copy(req[4:20], ip16)
		binary.BigEndian.PutUint16(req[20:22], targetPort)
	} else {
		c.Close()
		return nil, fmt.Errorf("invalid target ip %q", targetIP)
	}
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	var r2 [4]byte
	if _, err := io.ReadFull(c, r2[:]); err != nil || r2[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks connect failed: %v %v", err, r2)
	}
	skip := 6
	if r2[3] == 4 {
		skip = 18
	} else if r2[3] == 3 {
		var l [1]byte
		_, _ = io.ReadFull(c, l[:])
		skip = int(l[0]) + 2
	}
	if _, err := io.ReadFull(c, make([]byte, skip)); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func runClient(proxyAddr, targetIP string, targetPort uint16, upload, direct, withPing bool, streams int, dur, tailWin time.Duration) {
	var totalBytes, tailBytes atomic.Uint64
	if tailWin <= 0 || tailWin > dur/2 {
		tailWin = dur / 2
	}
	start := time.Now()
	tailStart := start.Add(dur - tailWin)
	stopAt := start.Add(dur)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	dial := func() (net.Conn, error) {
		if direct {
			return net.DialTimeout("tcp", net.JoinHostPort(targetIP, fmt.Sprintf("%d", targetPort)), 3*time.Second)
		}
		return dialSocks(proxyAddr, targetIP, targetPort)
	}

	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dial()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			if upload {
				_, _ = c.Write([]byte{'U'})
				buf := make([]byte, 128*1024)
				for time.Now().Before(stopAt) {
					n, err := c.Write(buf)
					if n > 0 {
						totalBytes.Add(uint64(n))
						if !time.Now().Before(tailStart) {
							tailBytes.Add(uint64(n))
						}
					}
					if err != nil {
						return
					}
				}
			} else {
				_, _ = c.Write([]byte{'D'})
				buf := make([]byte, 256*1024)
				for time.Now().Before(stopAt) {
					n, err := c.Read(buf)
					if n > 0 {
						totalBytes.Add(uint64(n))
						if !time.Now().Before(tailStart) {
							tailBytes.Add(uint64(n))
						}
					}
					if err != nil {
						return
					}
				}
			}
		}()
	}

	var pings []float64
	var pmu sync.Mutex
	if withPing && !direct {
		go func() {
			pc, err := dialSocks(proxyAddr, targetIP, targetPort)
			if err != nil {
				return
			}
			defer pc.Close()
			_, _ = pc.Write([]byte{'P'})
			b := []byte{1}
			for time.Now().Before(stopAt) {
				t0 := time.Now()
				_ = pc.SetDeadline(t0.Add(1500 * time.Millisecond))
				if _, err := pc.Write(b); err != nil {
					return
				}
				if _, err := io.ReadFull(pc, b); err != nil {
					return
				}
				rtt := float64(time.Since(t0).Microseconds()) / 1000.0
				pmu.Lock()
				pings = append(pings, rtt)
				pmu.Unlock()
				time.Sleep(150 * time.Millisecond)
			}
		}()
	}

	time.Sleep(dur)
	mu.Lock()
	for _, c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	wg.Wait()

	avgMbps := float64(totalBytes.Load()) * 8.0 / dur.Seconds() / 1e6
	steadyMbps := float64(tailBytes.Load()) * 8.0 / tailWin.Seconds() / 1e6
	if direct {
		fmt.Printf("%.1f\n", avgMbps)
		return
	}
	p50 := 0.0
	pmu.Lock()
	if len(pings) > 0 {
		sort.Float64s(pings)
		p50 = pings[len(pings)/2]
	}
	pmu.Unlock()
	fmt.Printf("%.1f %.1f %.0f\n", avgMbps, steadyMbps, p50)
}

func main() {
	mode := flag.String("mode", "server", "server|client|raw")
	addr := flag.String("addr", "10.91.0.2:19000", "listen addr (server) or socks5 addr (client)")
	target := flag.String("target", "10.91.0.2", "target server IP")
	port := flag.Int("port", 19000, "target server port")
	upload := flag.Bool("upload", false, "upload direction")
	noPing := flag.Bool("no-ping", false, "disable background 1B RTT probe stream")
	streams := flag.Int("streams", 4, "parallel TCP streams")
	dur := flag.Duration("dur", 6*time.Second, "measurement duration")
	tail := flag.Duration("tail", 2*time.Second, "steady-state tail window")
	flag.Parse()

	switch *mode {
	case "server":
		runServer(*addr)
	case "client":
		runClient(*addr, *target, uint16(*port), *upload, false, !*noPing, *streams, *dur, *tail)
	case "raw":
		runClient("", *target, uint16(*port), *upload, true, false, *streams, *dur, *tail)
	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
		os.Exit(2)
	}
}
