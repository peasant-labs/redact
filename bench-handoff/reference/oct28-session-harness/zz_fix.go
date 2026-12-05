package redact

import (
	"crypto/sha256"
	"os"
	"sync"
)

var zzNoResidue = os.Getenv("REDACT_NORESIDUE") == "1"
var zzMemo = os.Getenv("REDACT_MEMO") != ""
var zzCache = os.Getenv("REDACT_MEMO") == "2"
var zzOut sync.Map // input hash -> output (MEMO=2)
var zzFixed sync.Map // sha256 of strings known to be fixed points (outputs of a prior pass)

func zzResidue() ResidueDetector {
	if zzNoResidue {
		return nil
	}
	return NewResidueDetector()
}

// RedactText: experiment wrapper. With REDACT_MEMO=1, an input that equals an
// output this process already produced is returned unchanged (valid because
// redaction is idempotent at standard/minimal — verified separately).
func (r *DefaultRedactor) RedactText(input string) string {
	if !zzMemo || len(input) < 64 {
		return r.redactTextInner(input)
	}
	h := sha256.Sum256([]byte(input))
	if _, ok := zzFixed.Load(h); ok {
		return input
	}
	if zzCache {
		if v, ok := zzOut.Load(h); ok {
			// replay counts would be needed for an exact report; experiment only
			return v.(string)
		}
	}
	out := r.redactTextInner(input)
	if zzCache {
		zzOut.Store(h, out)
	}
	zzFixed.Store(sha256.Sum256([]byte(out)), struct{}{})
	return out
}
