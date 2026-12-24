package cipherrep_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	cr "github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep"
)

func openClientAndPolicy(t *testing.T, cfg cr.ClientConfig, policyJSON string) (*cr.Client, *cr.Policy) {
	t.Helper()
	client, err := cr.Init(cfg)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	policy, err := client.LoadPolicy([]byte(policyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	t.Cleanup(func() { _ = policy.Close() })
	return client, policy
}

func passingPipelineInput() cr.PipelineInput {
	ratings := make([]int64, 20)
	for i := range ratings {
		ratings[i] = 90
	}
	return cr.PipelineInput{
		Version: cr.VersionClaim{Major: 1},
		PresentedBinding: cr.PresentedBinding{
			PolicyID:   "market-trade-v1",
			DomainID:   "marketplace.trade",
			SuiteID:    "suite-a",
			AudienceID: "verifier-1",
		},
		Presentation: cr.FreshnessPresentation{IssuedAt: 1000, ExpiresAt: 2000, SnapshotTime: 1450, ChallengeID: "c-new"},
		Now:          1500,
		Ratings:      ratings,
	}
}

// The expected lists are the Rust facade's checks_passed for the same calls.
func TestChecksPassedAndPolicyID(t *testing.T) {
	client, policy := openClientAndPolicy(t, defaultConfig(), samplePolicy)
	in := passingPipelineInput()
	traced := in
	traced.LifecycleTraces = []cr.PipelineLifecycleTrace{{Machine: cr.MachineAuthorization, Events: []string{"issued"}}}
	badBinding := in.PresentedBinding
	badBinding.SuiteID = "suite-x"
	badPipeline := in
	badPipeline.PresentedBinding = badBinding

	cases := []struct {
		name   string
		call   func() (cr.VerificationResult, error)
		checks []string
	}{
		{"negotiate pass", func() (cr.VerificationResult, error) { return client.NegotiateVersion(1, 0, nil) },
			[]string{"version_gate"}},
		{"negotiate reject", func() (cr.VerificationResult, error) { return client.NegotiateVersion(2, 0, nil) }, nil},
		{"evaluate pass", func() (cr.VerificationResult, error) { return client.EvaluatePolicy(policy, in.Ratings) },
			[]string{"mock_r0_arithmetic"}},
		{"evaluate reject", func() (cr.VerificationResult, error) { return client.EvaluatePolicy(policy, nil) }, nil},
		{"binding pass", func() (cr.VerificationResult, error) {
			return client.CheckPolicyBinding(policy, in.PresentedBinding)
		}, []string{"policy_binding"}},
		{"binding reject", func() (cr.VerificationResult, error) {
			return client.CheckPolicyBinding(policy, badBinding)
		}, nil},
		{"freshness pass", func() (cr.VerificationResult, error) {
			return client.CheckFreshness(policy, in.Presentation, in.Now, nil)
		}, []string{"freshness"}},
		{"freshness reject", func() (cr.VerificationResult, error) {
			return client.CheckFreshness(policy, in.Presentation, in.Now, []string{"c-new"})
		}, nil},
		{"pipeline pass", func() (cr.VerificationResult, error) { return client.EvaluatePipeline(policy, in, nil) },
			[]string{"version_gate", "policy_binding", "freshness", "mock_r0_arithmetic"}},
		{"pipeline traces", func() (cr.VerificationResult, error) { return client.EvaluatePipeline(policy, traced, nil) },
			[]string{"version_gate", "policy_binding", "freshness", "lifecycle", "mock_r0_arithmetic"}},
		{"pipeline reject", func() (cr.VerificationResult, error) {
			return client.EvaluatePipeline(policy, badPipeline, nil)
		}, nil},
	}
	for _, tc := range cases {
		res, err := tc.call()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !slices.Equal(res.ChecksPassed, tc.checks) {
			t.Fatalf("%s: checks got %v want %v", tc.name, res.ChecksPassed, tc.checks)
		}
		if strings.HasPrefix(tc.name, "negotiate") {
			if res.PolicyID != nil {
				t.Fatalf("%s: unexpected policy ID %q", tc.name, *res.PolicyID)
			}
		} else if res.PolicyID == nil || *res.PolicyID != "market-trade-v1" {
			t.Fatalf("%s: policy ID got %v", tc.name, res.PolicyID)
		}
	}
}

// The typed replay must agree with the P05 fixture runner. Snapshot and
// presentation fixtures are excluded: the typed operation fails closed on them.
func TestLifecycleReplayMatchesLifecycleFixtures(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	files, err := filepath.Glob(filepath.Join("..", "..", "..", "tests", "fixtures", "lifecycle", "*.json"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	replayed := 0
	for _, path := range files {
		if filepath.Base(path) == "life-unknown-member.json" {
			continue // a typed call has no place for an extra member
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var doc struct {
			Input struct {
				Machine cr.LifecycleMachine `json:"machine"`
				Events  []string            `json:"events"`
			} `json:"input"`
		}
		// Fixtures with mistyped input cannot be expressed as a typed call.
		if json.Unmarshal(raw, &doc) != nil ||
			(doc.Input.Machine != cr.MachineAuthorization && doc.Input.Machine != cr.MachineContribution) {
			continue
		}
		want, err := client.ConformanceRun("P05-lifecycle", raw)
		if err != nil {
			t.Fatalf("ConformanceRun %s: %v", path, err)
		}
		got, err := client.LifecycleReplay(doc.Input.Machine, doc.Input.Events)
		if err != nil {
			t.Fatalf("LifecycleReplay %s: %v", path, err)
		}
		if got.Status != want.Status || deref(got.Reason) != deref(want.Reason) || deref(got.FinalState) != deref(want.FinalState) {
			t.Fatalf("%s: replay %+v, fixture runner %+v", path, got, want)
		}
		replayed++
	}
	if replayed < 15 {
		t.Fatalf("expected at least 15 replayable lifecycle fixtures, got %d", replayed)
	}
}

func deref[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

func TestLifecycleReplayRefusalsAndLimits(t *testing.T) {
	cfg := defaultConfig()
	cfg.Limits.MaxListLength = 4
	client, err := cr.Init(cfg)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	res, err := client.LifecycleReplay(cr.MachineAuthorization, []string{"issued", "consumed", "consumed"})
	if err != nil || res.Status != cr.StatusInvalid || deref(res.Reason) != string(cr.CodeDuplicateAuthorization) || res.FinalState != nil {
		t.Fatalf("double consume: res=%+v err=%v", res, err)
	}
	res, err = client.LifecycleReplay(cr.MachineAuthorization, nil)
	if err != nil || res.Status != cr.StatusContinue || deref(res.FinalState) != "created" {
		t.Fatalf("no events: res=%+v err=%v", res, err)
	}
	for _, machine := range []cr.LifecycleMachine{cr.MachineSnapshot, cr.MachinePresentation} {
		_, err = client.LifecycleReplay(machine, nil)
		var sdkErr *cr.SDKError
		if !errors.Is(err, cr.ErrCapabilityUnavailable) || !errors.As(err, &sdkErr) || !slices.Equal(sdkErr.BlockedBy, []string{"B15"}) {
			t.Fatalf("%s: expected CAPABILITY_UNAVAILABLE blocked by B15, got %v", machine, err)
		}
	}
	if _, err = client.LifecycleReplay("other", nil); !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("unknown machine: got %v", err)
	}
	if _, err = client.LifecycleReplay(cr.MachineAuthorization, make([]string, 5)); !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("over-limit list: got %v", err)
	}
}

func TestPolicyAndClientMetadata(t *testing.T) {
	for _, suites := range [][]string{{}, {"suite-ü", "suite-b"}} {
		doc, err := json.Marshal(map[string]any{
			"policy_id": "pölicy-π", "domain_id": "domäin", "audience_id": "受众",
			"allowed_suites": suites, "threshold": 75, "minimum_count": 3,
			"max_snapshot_age": 60, "protocol_major": 1,
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		client, policy := openClientAndPolicy(t, defaultConfig(), string(doc))
		if policy.PolicyID() != "pölicy-π" || policy.DomainID() != "domäin" || policy.AudienceID() != "受众" ||
			policy.Threshold() != 75 || policy.MinimumCount() != 3 || policy.MaxSnapshotAge() != 60 ||
			!slices.Equal(policy.AllowedSuites(), suites) {
			t.Fatalf("unexpected policy metadata for suites %v: %v", suites, policy.AllowedSuites())
		}
		cfg := defaultConfig()
		if client.SupportedMajor() != cfg.SupportedMajor || client.Limits() != cfg.Limits ||
			!slices.Equal(client.Capabilities(), cfg.Capabilities) {
			t.Fatalf("unexpected client metadata: %d %+v %v", client.SupportedMajor(), client.Limits(), client.Capabilities())
		}
		// Returned slices are copies.
		client.Capabilities()[0] = "changed"
		if len(suites) > 0 {
			policy.AllowedSuites()[0] = "changed"
			if policy.AllowedSuites()[0] != suites[0] {
				t.Fatal("AllowedSuites exposes internal state")
			}
		}
		if client.Capabilities()[0] != "clock" {
			t.Fatal("Capabilities exposes internal state")
		}
	}
}

func TestNegotiateVersionClaimAndKnownProfiles(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	ok, err := client.NegotiateVersionClaim(cr.VersionClaim{Major: 1, CriticalFields: []string{"policy-id"}})
	if err != nil || !ok.Accepted || ok.ReasonCode != nil {
		t.Fatalf("accepted claim: %+v err=%v", ok, err)
	}
	bad, err := client.NegotiateVersionClaim(cr.VersionClaim{Major: 2})
	if err != nil || bad.Accepted || deref(bad.ReasonCode) != string(cr.CodeUnsupportedVersion) {
		t.Fatalf("rejected claim: %+v err=%v", bad, err)
	}

	src, err := os.ReadFile(filepath.Join("..", "..", "..", "crates", "cipherrep-sdk", "src", "conformance.rs"))
	if err != nil {
		t.Fatalf("read conformance.rs: %v", err)
	}
	_, list, found := strings.Cut(string(src), "KNOWN_PROFILES: &[&str] = &[")
	list, _, closed := strings.Cut(list, "];")
	if !found || !closed {
		t.Fatal("KNOWN_PROFILES not found in conformance.rs")
	}
	var want []string
	for i, part := range strings.Split(list, `"`) {
		if i%2 == 1 {
			want = append(want, part)
		}
	}
	if !slices.Equal(cr.KnownProfiles, want) {
		t.Fatalf("KnownProfiles got %v want %v", cr.KnownProfiles, want)
	}
}

// Close must not free a handle while another goroutine is inside a C call.
func TestConcurrentCallsAndClose(t *testing.T) {
	for _, closeClient := range []bool{true, false} {
		client, policy := openClientAndPolicy(t, defaultConfig(), samplePolicy)
		in := passingPipelineInput()
		var started, done sync.WaitGroup
		for range 8 {
			started.Add(1)
			done.Add(1)
			go func() {
				defer done.Done()
				for i := range 50 {
					res, err := client.EvaluatePipeline(policy, in, nil)
					if i == 0 {
						started.Done()
					}
					if err != nil {
						if !errors.Is(err, cr.ErrInvalidInput) || !strings.Contains(err.Error(), "handle is closed") {
							t.Errorf("unexpected error: %v", err)
						}
						return
					}
					if res.Status != cr.StatusContinue {
						t.Errorf("unexpected result: %+v", res)
						return
					}
				}
			}()
		}
		started.Wait()
		if closeClient {
			_ = client.Close()
		} else {
			_ = policy.Close()
		}
		done.Wait()
		if _, err := client.EvaluatePipeline(policy, in, nil); !errors.Is(err, cr.ErrInvalidInput) {
			t.Fatalf("expected closed-handle error, got %v", err)
		}
	}
}
