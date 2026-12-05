package main

// LOCAL PROFILING HOOK - /tmp copy only, never committed.
import (
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"time"
)

var stopLocalProf = func() {}

func init() {
	cpu := os.Getenv("PEASANT_CPUPROFILE")
	heap := os.Getenv("PEASANT_HEAPPROFILE")
	if cpu == "" && heap == "" {
		return
	}
	if r := os.Getenv("PEASANT_MEMPROFILERATE"); r != "" {
		var n int
		fmt.Sscan(r, &n)
		runtime.MemProfileRate = n
	}
	var f *os.File
	if cpu != "" {
		f, _ = os.Create(cpu)
		pprof.StartCPUProfile(f)
	}
	done := make(chan struct{})
	var peak uint64
	if heap != "" {
		go func() {
			t := time.NewTicker(25 * time.Millisecond)
			for {
				select {
				case <-done:
					return
				case <-t.C:
					var ms runtime.MemStats
					runtime.ReadMemStats(&ms)
					if ms.HeapInuse > peak+peak/10 && ms.HeapInuse > 8<<20 {
						peak = ms.HeapInuse
						if hf, err := os.Create(heap + ".peak"); err == nil {
							pprof.Lookup("heap").WriteTo(hf, 0)
							hf.Close()
						}
					}
				}
			}
		}()
	}
	stopLocalProf = func() {
		close(done)
		if cpu != "" {
			pprof.StopCPUProfile()
			f.Close()
		}
		if heap != "" {
			if hf, err := os.Create(heap); err == nil {
				pprof.Lookup("allocs").WriteTo(hf, 0)
				hf.Close()
			}
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			fmt.Fprintf(os.Stderr, "LOCALPROF peak_heapinuse=%d total_alloc=%d mallocs=%d numgc=%d gomaxprocs=%d\n", peak, ms.TotalAlloc, ms.Mallocs, ms.NumGC, runtime.GOMAXPROCS(0))
		}
	}
}
