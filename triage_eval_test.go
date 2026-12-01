//go:build triageeval

package main

// The triage evaluation driver: runs the real judge (snippet reading,
// redaction, pack, cache) over the findings of benchmark scans and writes one
// verdict per finding, so "nox + LLM" can be scored against "nox" on the same
// findings. It spends money: every uncached call is metered and the run stops
// at TRIAGE_EVAL_MAX_USD.
//
//	TRIAGE_EVAL_RESULTS  dir of <repo>/findings.json (nox scan output)
//	TRIAGE_EVAL_REPOS    dir of <repo>/ checkouts the findings point into
//	TRIAGE_EVAL_IDS      file, one repo id per line
//	TRIAGE_EVAL_OUT      verdicts JSONL to append to
//	TRIAGE_EVAL_SAMPLE   optional file of "<repo>\t<fingerprint>" to judge only those
//	TRIAGE_EVAL_MAX_USD  hard spend cap; TRIAGE_EVAL_IN_PER_M / _OUT_PER_M are the rates
//
//	go test -tags triageeval -run TestTriageEval -timeout 0 -v .

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	pluginv1 "github.com/nox-hq/nox/gen/nox/plugin/v1"
	plannerllm "go.klarlabs.de/agent/contrib/planner-llm"
)

type meter struct {
	inner          plannerllm.Provider
	inRate, outRat float64
	maxUSD         float64

	mu       sync.Mutex
	calls    int
	in, out  int
	stopped  bool
	firstLog bool
}

func (m *meter) Name() string { return m.inner.Name() }

func (m *meter) spentLocked() float64 {
	return float64(m.in)/1e6*m.inRate + float64(m.out)/1e6*m.outRat
}

func (m *meter) Complete(ctx context.Context, req plannerllm.CompletionRequest) (plannerllm.CompletionResponse, error) {
	m.mu.Lock()
	if m.stopped || m.spentLocked() >= m.maxUSD {
		m.stopped = true
		m.mu.Unlock()
		return plannerllm.CompletionResponse{}, fmt.Errorf("budget exhausted")
	}
	m.mu.Unlock()
	resp, err := m.inner.Complete(ctx, req)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.in += resp.Usage.PromptTokens
	m.out += resp.Usage.CompletionTokens
	if !m.firstLog && err == nil {
		m.firstLog = true
		fmt.Fprintf(os.Stderr, "first call: model=%s prompt_tokens=%d completion_tokens=%d\n",
			resp.Model, resp.Usage.PromptTokens, resp.Usage.CompletionTokens)
	}
	return resp, err
}

type evalFinding struct {
	RuleID     string
	Severity   string
	Confidence string
	Location   struct {
		FilePath           string
		StartLine, EndLine int
	}
	Message     string
	Fingerprint string
	Metadata    map[string]string
}

var sevByName = map[string]pluginv1.Severity{
	"critical": pluginv1.Severity_SEVERITY_CRITICAL, "high": pluginv1.Severity_SEVERITY_HIGH,
	"medium": pluginv1.Severity_SEVERITY_MEDIUM, "low": pluginv1.Severity_SEVERITY_LOW,
	"info": pluginv1.Severity_SEVERITY_INFO,
}

var confByName = map[string]pluginv1.Confidence{
	"high": pluginv1.Confidence_CONFIDENCE_HIGH, "medium": pluginv1.Confidence_CONFIDENCE_MEDIUM,
	"low": pluginv1.Confidence_CONFIDENCE_LOW,
}

func toProto(e evalFinding) *pluginv1.Finding {
	return &pluginv1.Finding{
		RuleId:      e.RuleID,
		Severity:    sevByName[e.Severity],
		Confidence:  confByName[e.Confidence],
		Message:     e.Message,
		Fingerprint: e.Fingerprint,
		Metadata:    e.Metadata,
		Location: &pluginv1.Location{
			FilePath: e.Location.FilePath, StartLine: int32(e.Location.StartLine), EndLine: int32(e.Location.EndLine),
		},
	}
}

// dryProvider answers UNCERTAIN without a network call and reports a token
// estimate (4 characters a token), to size a run before paying for it.
type dryProvider struct{}

func (dryProvider) Name() string { return "dry" }

func (dryProvider) Complete(_ context.Context, req plannerllm.CompletionRequest) (plannerllm.CompletionResponse, error) {
	n := 0
	for _, msg := range req.Messages {
		n += len(msg.Content)
	}
	return plannerllm.CompletionResponse{Model: "dry", Message: plannerllm.Message{Role: "assistant", Content: "UNCERTAIN\ndry run"},
		Usage: plannerllm.Usage{PromptTokens: n / 4, CompletionTokens: 30}}, nil
}

func envFloat(t *testing.T, k string) float64 {
	v, err := strconv.ParseFloat(os.Getenv(k), 64)
	if err != nil || v <= 0 {
		t.Fatalf("%s must be a positive number", k)
	}
	return v
}

func readLines(t *testing.T, p string) []string {
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func TestTriageEval(t *testing.T) {
	results, repos := os.Getenv("TRIAGE_EVAL_RESULTS"), os.Getenv("TRIAGE_EVAL_REPOS")
	if results == "" || repos == "" {
		t.Skip("TRIAGE_EVAL_* not set")
	}
	dry := os.Getenv("TRIAGE_EVAL_DRY") == "1"
	var provider plannerllm.Provider = dryProvider{}
	model := "dry"
	if !dry {
		var err error
		if provider, model, err = resolveProvider(); err != nil {
			t.Fatalf("provider: %v", err)
		}
	}
	m := &meter{inner: provider, inRate: envFloat(t, "TRIAGE_EVAL_IN_PER_M"), outRat: envFloat(t, "TRIAGE_EVAL_OUT_PER_M"), maxUSD: envFloat(t, "TRIAGE_EVAL_MAX_USD")}
	pack, err := loadPack()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := defaultCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	cfg := loadAIConfig(map[string]any{}, os.Getenv)
	cfg.MaxFindings = 0

	var sample map[string]map[string]bool
	if p := os.Getenv("TRIAGE_EVAL_SAMPLE"); p != "" {
		sample = map[string]map[string]bool{}
		for _, l := range readLines(t, p) {
			repo, fp, _ := strings.Cut(l, "\t")
			if sample[repo] == nil {
				sample[repo] = map[string]bool{}
			}
			sample[repo][fp] = true
		}
	}

	out, err := os.OpenFile(os.Getenv("TRIAGE_EVAL_OUT"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	w := bufio.NewWriter(out)
	defer w.Flush()

	start := time.Now()
	total := 0
	for _, id := range readLines(t, os.Getenv("TRIAGE_EVAL_IDS")) {
		if sample != nil && sample[id] == nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(results, id, "findings.json"))
		if err != nil {
			t.Logf("%s: %v", id, err)
			continue
		}
		var doc struct{ Findings []evalFinding }
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		var fs []*pluginv1.Finding
		for _, e := range doc.Findings {
			if sample != nil && !sample[id][e.Fingerprint] {
				continue
			}
			fs = append(fs, toProto(e))
		}
		var cache *verdictCache
		if !dry { // a dry verdict must never be served as a real one
			cache = &verdictCache{dir: dir}
		}
		j := &judge{provider: m, providerName: providerName(), model: model, pack: pack,
			root: filepath.Join(repos, id), cfg: cfg, cache: cache}
		// Every finding, not selectCandidates: the gates are a product choice,
		// and the evaluation must see the verdict on each scored finding.
		for _, v := range j.run(context.Background(), dedupeFindings(fs)) {
			rec, _ := json.Marshal(map[string]any{"repo": id, "fingerprint": v.fingerprint, "verdict": v.verdict, "rationale": v.rationale, "cached": v.cached, "pack": pack.version, "model": model})
			w.Write(append(rec, '\n'))
			total++
		}
		w.Flush()
		m.mu.Lock()
		t.Logf("%s: %d findings; total %d, calls %d, spent $%.2f, %s", id, len(fs), total, m.calls, m.spentLocked(), time.Since(start).Round(time.Second))
		stopped := m.stopped
		m.mu.Unlock()
		if stopped {
			t.Logf("budget cap $%.2f reached; stopping", m.maxUSD)
			break
		}
	}
}
