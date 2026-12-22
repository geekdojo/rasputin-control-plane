package radius

import (
	"bufio"
	"crypto/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// BenchmarkCheckConcurrent measures N concurrent Argon2id checks at the
// decider's parameters, for setting maxConcurrentChecks (TC-1043-39): it
// reports ns/check and, where /proc has it, the peak RSS in KiB.
func BenchmarkCheckConcurrent(b *testing.B) {
	v, err := NewVerifier(secret.New([]byte("bench-password")), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	parsed, err := ParseVerifier(v)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{1, 2, 4, 8} {
		b.Run("N="+strconv.Itoa(n), func(b *testing.B) {
			var c Argon2Checker
			pw := secret.New([]byte("bench-password"))
			b.ResetTimer()
			for range b.N {
				var wg sync.WaitGroup
				for range n {
					wg.Add(1)
					go func() { defer wg.Done(); c.Check(parsed, pw) }()
				}
				wg.Wait()
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N), "ns/check")
			if kib, ok := vmHWM(); ok {
				b.ReportMetric(float64(kib), "VmHWM-KiB")
			}
		})
	}
}

// vmHWM is the process's peak RSS from /proc/self/status, in KiB.
func vmHWM() (int64, bool) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if rest, ok := strings.CutPrefix(s.Text(), "VmHWM:"); ok {
			n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
