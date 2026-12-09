// Go side of the side-by-side. Same inputs as the Rust side (../data/<scenario>/).
// Output: one TSV line per (variant, request). Timing method is identical to rust/src/main.rs:
//   warm-up, then RUNS runs of N calls; mean ns/call per run -> median/min/max over runs;
//   then SAMPLES individually timed calls -> p50/p99 (includes clock-read overhead, printed too).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"sort"
	"time"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
)

type reqSpec struct {
	Name    string         `json:"name"`
	PType   string         `json:"ptype"`
	PID     string         `json:"pid"`
	Action  string         `json:"action"`
	RType   string         `json:"rtype"`
	RID     string         `json:"rid"`
	Context map[string]any `json:"context"`
	Expect  string         `json:"expect"`
}

var sink any

func uid(t, id string) types.EntityUID { return types.NewEntityUID(types.EntityType(t), types.String(id)) }

func ctxFromJSON(raw []byte) types.Record {
	var r types.Record
	if err := r.UnmarshalJSON(raw); err != nil {
		panic(err)
	}
	return r
}

func median(v []float64) float64 { s := append([]float64(nil), v...); sort.Float64s(s); return s[len(s)/2] }

func main() {
	dir := flag.String("data", "", "scenario dir")
	scen := flag.String("scenario", "", "label")
	variants := flag.String("variants", "authorize", "comma list")
	runs := flag.Int("runs", 7, "runs")
	targetMs := flag.Int("target-ms", 400, "target ms per run")
	samples := flag.Int("samples", 100000, "per-call timed samples")
	only := flag.String("only", "", "only this request name")
	prof := flag.String("cpuprofile", "", "write pprof cpu profile of the timed loop")
	flag.Parse()

	pol, _ := os.ReadFile(*dir + "/policies.cedar")
	entRaw, _ := os.ReadFile(*dir + "/entities.json")
	reqRaw, _ := os.ReadFile(*dir + "/requests.json")
	var specs []reqSpec
	if err := json.Unmarshal(reqRaw, &specs); err != nil {
		panic(err)
	}
	ps, err := cedar.NewPolicySetFromBytes("p", pol)
	if err != nil {
		panic(err)
	}
	var em cedar.EntityMap
	if err := json.Unmarshal(entRaw, &em); err != nil {
		panic(err)
	}

	// clock overhead
	t0 := time.Now()
	for i := 0; i < 1000000; i++ {
		_ = time.Now()
	}
	clk := float64(time.Since(t0).Nanoseconds()) / 1e6
	fmt.Printf("#go %s GOMAXPROCS=%d cedar-go=v1.9.4 clock_read_ns=%.1f scenario=%s entities=%d\n", runtime.Version(), runtime.GOMAXPROCS(0), clk, *scen, len(em))

	for _, vname := range splitComma(*variants) {
		for _, sp := range specs {
			if *only != "" && sp.Name != *only {
				continue
			}
			ctxJSON, _ := json.Marshal(sp.Context)
			prebuilt := cedar.Request{Principal: uid(sp.PType, sp.PID), Action: uid("Substrate::Action", sp.Action),
				Resource: uid(sp.RType, sp.RID), Context: ctxFromJSON(ctxJSON)}
			want := sp.Expect == "allow"
			// one call per variant. Each returns the decision so the compiler cannot drop it.
			var call func() bool
			switch vname {
			case "authorize": // request value built once (original bench)
				call = func() bool { d, _ := cedar.Authorize(ps, em, prebuilt); return bool(d) }
			case "authorize_decode": // + walk diagnostics reasons/errors like a caller that logs them
				call = func() bool {
					d, diag := cedar.Authorize(ps, em, prebuilt)
					n := len(diag.Errors)
					for _, r := range diag.Reasons {
						n += len(r.PolicyID)
					}
					sink = n
					return bool(d)
				}
			case "req_per_call_struct": // uids + context record rebuilt from Go values each call
				kv := sp.Context
				call = func() bool {
					m := cedar.RecordMap{}
					for k, v := range kv {
						switch x := v.(type) {
						case string:
							m[cedar.String(k)] = cedar.String(x)
						case bool:
							m[cedar.String(k)] = cedar.Boolean(x)
						case float64:
							m[cedar.String(k)] = cedar.Long(int64(x))
						}
					}
					r := cedar.Request{Principal: uid(sp.PType, sp.PID), Action: uid("Substrate::Action", sp.Action),
						Resource: uid(sp.RType, sp.RID), Context: cedar.NewRecord(m)}
					d, _ := cedar.Authorize(ps, em, r)
					return bool(d)
				}
			case "req_per_call_json": // context parsed from JSON text each call (Rust Context::from_json_str analogue)
				call = func() bool {
					r := cedar.Request{Principal: uid(sp.PType, sp.PID), Action: uid("Substrate::Action", sp.Action),
						Resource: uid(sp.RType, sp.RID), Context: ctxFromJSON(ctxJSON)}
					d, _ := cedar.Authorize(ps, em, r)
					return bool(d)
				}
			case "entities_json_per_call": // entities re-parsed every call (what NOT to do); base scenario only
				call = func() bool {
					var e cedar.EntityMap
					if err := json.Unmarshal(entRaw, &e); err != nil {
						panic(err)
					}
					d, _ := cedar.Authorize(ps, e, prebuilt)
					return bool(d)
				}
			default:
				panic("unknown variant " + vname)
			}
			if call() != want {
				fmt.Fprintf(os.Stderr, "WRONG DECISION %s %s\n", vname, sp.Name)
				os.Exit(2)
			}
			// calibrate
			n := 1
			for {
				t := time.Now()
				for i := 0; i < n; i++ {
					sink = call()
				}
				if time.Since(t) > time.Duration(*targetMs)*time.Millisecond/8 || n > 1<<26 {
					per := float64(time.Since(t).Nanoseconds()) / float64(n)
					n = int(float64(*targetMs)*1e6 / per)
					if n < 1 {
						n = 1
					}
					break
				}
				n *= 4
			}
			for i := 0; i < n/2+1; i++ { // warm-up
				sink = call()
			}
			if *prof != "" {
				f, _ := os.Create(*prof)
				pprof.StartCPUProfile(f)
				defer func() { pprof.StopCPUProfile(); f.Close() }()
			}
			var runsNs []float64
			var ms0, ms1 runtime.MemStats
			runtime.ReadMemStats(&ms0)
			for r := 0; r < *runs; r++ {
				t := time.Now()
				for i := 0; i < n; i++ {
					sink = call()
				}
				runsNs = append(runsNs, float64(time.Since(t).Nanoseconds())/float64(n))
			}
			runtime.ReadMemStats(&ms1)
			calls := float64(n * *runs)
			allocs := float64(ms1.Mallocs-ms0.Mallocs) / calls
			bytes := float64(ms1.TotalAlloc-ms0.TotalAlloc) / calls
			// per-call timing
			ps_ := make([]float64, *samples)
			for i := range ps_ {
				t := time.Now()
				sink = call()
				ps_[i] = float64(time.Since(t).Nanoseconds())
			}
			sort.Float64s(ps_)
			sort.Float64s(runsNs)
			fmt.Printf("GO\tcedar-go-1.9.4\t%s\t%s\t%s\tmedian_ns=%.0f\tmin=%.0f\tmax=%.0f\tp50=%.0f\tp99=%.0f\tallocs=%.1f\tbytes=%.0f\tn=%d\n",
				*scen, vname, sp.Name, median(runsNs), runsNs[0], runsNs[len(runsNs)-1], ps_[len(ps_)/2], ps_[len(ps_)*99/100], allocs, bytes, n)
		}
	}
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == ',' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	return append(out, cur)
}
