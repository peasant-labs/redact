package redact

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func loadDump(t *testing.T) []string {
	p := os.Getenv("DUMP")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skip("no DUMP")
	}
	var out []string
	for i := 0; i+4 <= len(b); {
		n := int(binary.LittleEndian.Uint32(b[i:]))
		out = append(out, string(b[i+4:i+4+n]))
		i += 4 + n
	}
	return out
}

func TestZZBreakdown(t *testing.T) {
	in := loadDump(t)
	var total int
	lens := make([]int, len(in))
	uniq := map[[32]byte]struct{}{}
	for i, s := range in {
		total += len(s)
		lens[i] = len(s)
		uniq[sha256.Sum256([]byte(s))] = struct{}{}
	}
	sort.Ints(lens)
	pct := func(p float64) int { return lens[int(float64(len(lens)-1)*p)] }
	fmt.Printf("CORPUS calls=%d bytes=%d unique_inputs=%d p50=%d p90=%d p99=%d max=%d\n", len(in), total, len(uniq), pct(.5), pct(.9), pct(.99), lens[len(lens)-1])
	// byte share by size bucket
	buckets := []int{256, 4096, 65536, 1 << 20, 1 << 30}
	bb := make([]int, len(buckets))
	for _, n := range lens {
		for j, lim := range buckets {
			if n <= lim {
				bb[j] += n
				break
			}
		}
	}
	fmt.Printf("BYTES_BY_LEN <=256:%d <=4K:%d <=64K:%d <=1M:%d >1M:%d\n", bb[0], bb[1], bb[2], bb[3], bb[4])

	r, _ := NewRedactor(Standard, nil, XDGPaths{})
	dr := r.(*DefaultRedactor)
	// whole RedactText
	runtime.GC()
	t0 := time.Now()
	for _, s := range in {
		dr.RedactText(s)
	}
	whole := time.Since(t0)
	fmt.Printf("WHOLE RedactText %.3fs  (%.2f MB/s)\n", whole.Seconds(), float64(total)/1e6/whole.Seconds())

	// per active rule detect
	type row struct {
		id  string
		d   time.Duration
		hit int
	}
	var rows []row
	var detSum time.Duration
	for _, rule := range Rules {
		if !dr.isActiveRule(rule) || rule.Pattern == nil {
			continue
		}
		hits := 0
		t0 := time.Now()
		for _, s := range in {
			for _, loc := range rule.Pattern.FindAllStringIndex(s, -1) {
				if rule.FilterFn == nil || rule.FilterFn(s[loc[0]:loc[1]], s, loc[0]) {
					hits++
				}
			}
		}
		d := time.Since(t0)
		detSum += d
		rows = append(rows, row{rule.ID, d, hits})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].d > rows[j].d })
	fmt.Printf("DETECT_SUM %.3fs over %d active rules\n", detSum.Seconds(), len(rows))
	for _, x := range rows {
		fmt.Printf("DETECT %-28s %8.3fs %5.1f%% hits=%d\n", x.id, x.d.Seconds(), 100*x.d.Seconds()/whole.Seconds(), x.hit)
	}
	// residue
	var rrows []row
	var resSum time.Duration
	for _, rule := range ResidueRules {
		hits := 0
		t0 := time.Now()
		for _, s := range in {
			hits += len(rule.Pattern.FindAllStringIndex(s, -1))
		}
		d := time.Since(t0)
		resSum += d
		rrows = append(rrows, row{rule.ID, d, hits})
	}
	sort.Slice(rrows, func(i, j int) bool { return rrows[i].d > rrows[j].d })
	fmt.Printf("RESIDUE_SUM %.3fs over %d rules\n", resSum.Seconds(), len(rrows))
	for _, x := range rrows[:15] {
		fmt.Printf("RESIDUE %-34s %8.3fs %5.1f%% hits=%d\n", x.id, x.d.Seconds(), 100*x.d.Seconds()/whole.Seconds(), x.hit)
	}
	// residue detector total incl previews, on redacted text
	outs := make([]string, len(in))
	for i, s := range in {
		outs[i] = dr.RedactText(s)
	}
	nw := 0
	t0 = time.Now()
	for _, s := range outs {
		nw += len(NewResidueDetector().Scan(s))
	}
	fmt.Printf("RESIDUE_SCAN_ON_OUTPUT %.3fs warnings=%d\n", time.Since(t0).Seconds(), nw)
	fmt.Printf("REPORT_WARNINGS_ACCUMULATED %d (after 2 passes)\n", len(dr.Report().Warnings))

	// Experiment A: no residue
	r2, _ := NewRedactor(Standard, nil, XDGPaths{})
	d2 := r2.(*DefaultRedactor)
	d2.residueDetector = nil
	t0 = time.Now()
	for _, s := range in {
		d2.RedactText(s)
	}
	noRes := time.Since(t0)
	fmt.Printf("EXP_A no_residue %.3fs (%.1f%% of whole)\n", noRes.Seconds(), 100*noRes.Seconds()/whole.Seconds())

	// Experiment B: memo of produced outputs (fixed points) – simulate 3 passes where passes 2,3 see outputs
	// measure idempotence: RedactText(out)==out ?
	nonIdem := 0
	for _, s := range outs[:min(len(outs), 200000)] {
		if dr.RedactText(s) != s {
			nonIdem++
		}
	}
	fmt.Printf("IDEMPOTENCE non_fixed_points=%d of %d\n", nonIdem, min(len(outs), 200000))

	// Experiment C: parallel across 8 workers (sessions are independent)
	r3, _ := NewRedactor(Standard, nil, XDGPaths{})
	var wg sync.WaitGroup
	t0 = time.Now()
	w := runtime.GOMAXPROCS(0)
	for k := 0; k < w; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for i := k; i < len(in); i += w {
				r3.RedactText(in[i])
			}
		}(k)
	}
	wg.Wait()
	par := time.Since(t0)
	fmt.Printf("EXP_C parallel_%d %.3fs (%.2fx)\n", w, par.Seconds(), whole.Seconds()/par.Seconds())

	// Experiment D: literal prefilter for top detect rules: skip strings lacking a required byte
	_ = strings.Contains
}
