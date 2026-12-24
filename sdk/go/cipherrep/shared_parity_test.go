package cipherrep_test

// Runs tests/sdk-parity/vectors.json through the Go binding over the C ABI.
// An unknown op or member fails the run.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	cr "github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep"
)

type parityClient struct {
	SupportedMajor      int64    `json:"supportedMajor"`
	KnownCriticalFields []string `json:"knownCriticalFields"`
	Capabilities        []string `json:"capabilities"`
	MaxInputBytes       int64    `json:"maxInputBytes"`
	MaxListLength       int64    `json:"maxListLength"`
}

type parityCase struct {
	ID     string            `json:"id"`
	Op     string            `json:"op"`
	Client parityClient      `json:"client"`
	Policy json.RawMessage   `json:"policy"`
	Input  json.RawMessage   `json:"input"`
	Expect map[string]any    `json:"expect"`
	Skips  map[string]string `json:"notExpressible"`
}

type parityBinding struct {
	PolicyID   string `json:"policyId"`
	DomainID   string `json:"domainId"`
	SuiteID    string `json:"suiteId"`
	AudienceID string `json:"audienceId"`
}

func (b parityBinding) typed() cr.PresentedBinding {
	return cr.PresentedBinding{PolicyID: b.PolicyID, DomainID: b.DomainID, SuiteID: b.SuiteID, AudienceID: b.AudienceID}
}

type parityPresentation struct {
	IssuedAt     int64  `json:"issuedAt"`
	ExpiresAt    int64  `json:"expiresAt"`
	SnapshotTime int64  `json:"snapshotTime"`
	ChallengeID  string `json:"challengeId"`
}

func (p parityPresentation) typed() cr.FreshnessPresentation {
	return cr.FreshnessPresentation{IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt, SnapshotTime: p.SnapshotTime, ChallengeID: p.ChallengeID}
}

func decodeStrict(t *testing.T, raw []byte, into any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

func paritySetup(c parityClient) (*cr.Client, error) {
	return cr.Init(cr.ClientConfig{
		SupportedMajor:      c.SupportedMajor,
		KnownCriticalFields: c.KnownCriticalFields,
		Capabilities:        c.Capabilities,
		Limits:              cr.ResourceLimits{MaxInputBytes: c.MaxInputBytes, MaxListLength: c.MaxListLength},
	})
}

func parityVerdict(t *testing.T, r cr.VerificationResult, err error) (map[string]any, error) {
	t.Helper()
	if err != nil {
		return nil, err
	}
	if !r.Mock || r.AuthorizesClaim() {
		t.Fatal("result is not marked mock")
	}
	return map[string]any{
		"status":       r.Status,
		"reason":       r.Reason,
		"checksPassed": append([]string{}, r.ChecksPassed...),
		"policyId":     r.PolicyID,
	}, nil
}

func runParityCase(t *testing.T, client *cr.Client, policy *cr.Policy, tc parityCase) (map[string]any, error) {
	t.Helper()
	switch tc.Op {
	case "negotiate_version":
		var in struct {
			Major          int64    `json:"major"`
			Minor          int64    `json:"minor"`
			CriticalFields []string `json:"criticalFields"`
		}
		decodeStrict(t, tc.Input, &in)
		r, err := client.NegotiateVersion(in.Major, in.Minor, in.CriticalFields)
		return parityVerdict(t, r, err)
	case "load_policy":
		var in struct {
			Document string `json:"document"`
		}
		decodeStrict(t, tc.Input, &in)
		p, err := client.LoadPolicy([]byte(in.Document))
		if err != nil {
			return nil, err
		}
		defer func() { _ = p.Close() }()
		return map[string]any{
			"policyId": p.PolicyID(), "domainId": p.DomainID(), "audienceId": p.AudienceID(),
			"allowedSuites": p.AllowedSuites(), "threshold": p.Threshold(),
			"minimumCount": p.MinimumCount(), "maxSnapshotAge": p.MaxSnapshotAge(),
		}, nil
	case "evaluate_policy":
		var in struct {
			Ratings []int64 `json:"ratings"`
		}
		decodeStrict(t, tc.Input, &in)
		r, err := client.EvaluatePolicy(policy, in.Ratings)
		return parityVerdict(t, r, err)
	case "check_policy_binding":
		var in parityBinding
		decodeStrict(t, tc.Input, &in)
		r, err := client.CheckPolicyBinding(policy, in.typed())
		return parityVerdict(t, r, err)
	case "check_freshness":
		var in struct {
			Presentation   parityPresentation `json:"presentation"`
			Now            int64              `json:"now"`
			SeenChallenges []string           `json:"seenChallenges"`
		}
		decodeStrict(t, tc.Input, &in)
		r, err := client.CheckFreshness(policy, in.Presentation.typed(), in.Now, in.SeenChallenges)
		return parityVerdict(t, r, err)
	case "lifecycle_apply_event":
		var in struct {
			Machine      cr.LifecycleMachine `json:"machine"`
			CurrentState string              `json:"currentState"`
			Event        string              `json:"event"`
		}
		decodeStrict(t, tc.Input, &in)
		r, err := client.LifecycleApplyEvent(cr.LifecycleEvent{Machine: in.Machine, CurrentState: in.CurrentState, Event: in.Event})
		if err != nil {
			return nil, err
		}
		return map[string]any{"nextState": r.NextState, "idempotentReplay": r.IdempotentReplay}, nil
	case "lifecycle_replay":
		var in struct {
			Machine cr.LifecycleMachine `json:"machine"`
			Events  []string            `json:"events"`
		}
		decodeStrict(t, tc.Input, &in)
		r, err := client.LifecycleReplay(in.Machine, in.Events)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": r.Status, "reason": r.Reason, "finalState": r.FinalState}, nil
	case "evaluate_pipeline":
		var in struct {
			Input struct {
				Version struct {
					Major          int64    `json:"major"`
					Minor          int64    `json:"minor"`
					CriticalFields []string `json:"criticalFields"`
				} `json:"version"`
				PresentedBinding parityBinding      `json:"presentedBinding"`
				Presentation     parityPresentation `json:"presentation"`
				Now              int64              `json:"now"`
				LifecycleTraces  []struct {
					Machine cr.LifecycleMachine `json:"machine"`
					Events  []string            `json:"events"`
				} `json:"lifecycleTraces"`
				Ratings []int64 `json:"ratings"`
			} `json:"input"`
			SeenChallenges []string `json:"seenChallenges"`
		}
		decodeStrict(t, tc.Input, &in)
		p := in.Input
		typed := cr.PipelineInput{
			Version:          cr.VersionClaim{Major: p.Version.Major, Minor: p.Version.Minor, CriticalFields: p.Version.CriticalFields},
			PresentedBinding: p.PresentedBinding.typed(),
			Presentation:     p.Presentation.typed(),
			Now:              p.Now,
			Ratings:          p.Ratings,
		}
		for _, trace := range p.LifecycleTraces {
			typed.LifecycleTraces = append(typed.LifecycleTraces, cr.PipelineLifecycleTrace{Machine: trace.Machine, Events: trace.Events})
		}
		r, err := client.EvaluatePipeline(policy, typed, in.SeenChallenges)
		return parityVerdict(t, r, err)
	case "evaluate_retention":
		var in struct {
			RecordClass cr.RecordClass `json:"recordClass"`
			Policy      struct {
				Mode cr.ExpiryMode `json:"mode"`
				TTL  int64         `json:"ttl"`
			} `json:"policy"`
			SentAt          int64              `json:"sentAt"`
			ReadAt          *int64             `json:"readAt"`
			Now             int64              `json:"now"`
			RequestedAction cr.RetentionAction `json:"requestedAction"`
		}
		decodeStrict(t, tc.Input, &in)
		r, err := client.EvaluateRetention(cr.RetentionInput{
			RecordClass: in.RecordClass, Policy: cr.ExpiryPolicy{Mode: in.Policy.Mode, TTL: in.Policy.TTL},
			SentAt: in.SentAt, ReadAt: in.ReadAt, Now: in.Now, RequestedAction: in.RequestedAction,
		})
		if err != nil {
			return nil, err
		}
		if !r.Mock {
			t.Fatal("result is not marked mock")
		}
		return map[string]any{"status": r.Status, "reason": r.Reason, "state": r.State}, nil
	case "evaluate_diversity":
		var in struct {
			Contributions []struct {
				CounterpartyID string        `json:"counterpartyId"`
				Rating         int64         `json:"rating"`
				Provenance     cr.Provenance `json:"provenance"`
			} `json:"contributions"`
			Policy struct {
				MinUniqueCounterparties int64 `json:"minUniqueCounterparties"`
				RepeatK                 int64 `json:"repeatK"`
				MinRepeatCounterparties int64 `json:"minRepeatCounterparties"`
				PerCounterpartyCap      int64 `json:"perCounterpartyCap"`
				MinSaturatedDepth       int64 `json:"minSaturatedDepth"`
				MinTotalRatings         int64 `json:"minTotalRatings"`
			} `json:"policy"`
		}
		decodeStrict(t, tc.Input, &in)
		var rows []cr.DiversityContribution
		for _, row := range in.Contributions {
			rows = append(rows, cr.DiversityContribution{CounterpartyID: row.CounterpartyID, Rating: row.Rating, Provenance: row.Provenance})
		}
		r, err := client.EvaluateDiversity(rows, cr.DiversityPolicy(in.Policy))
		if err != nil {
			return nil, err
		}
		if !r.Mock {
			t.Fatal("result is not marked mock")
		}
		return map[string]any{
			"status": r.Status, "reason": r.Reason,
			"uniqueCounterparties": r.UniqueCounterparties, "repeatCounterparties": r.RepeatCounterparties,
			"saturatedDepth": r.SaturatedDepth, "totalRatings": r.TotalRatings,
		}, nil
	case "verify_presentation":
		decodeStrict(t, tc.Input, &struct{}{})
		r, err := client.VerifyPresentation(policy, cr.PresentationInput{
			Presentation: []byte{0}, Challenge: []byte{0}, Audience: "a",
			Snapshot: cr.SnapshotRef{SnapshotID: "s", PolicyVersion: "v"},
		})
		return parityVerdict(t, r, err)
	case "validate_credential":
		decodeStrict(t, tc.Input, &struct{}{})
		r, err := client.ValidateCredential(cr.CredentialInput{CredentialBytes: []byte{0}})
		return parityVerdict(t, r, err)
	}
	t.Fatalf("unknown op %q", tc.Op)
	return nil, nil
}

// asJSON gives typed and decoded values the same shape for comparison.
func asJSON(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func TestSharedParityVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "sdk-parity", "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Format    string       `json:"format"`
		Status    string       `json:"status"`
		CaseCount int          `json:"caseCount"`
		Cases     []parityCase `json:"cases"`
	}
	decodeStrict(t, raw, &file)
	if file.Format != "cipherrep.sdk-parity.v0" {
		t.Fatalf("unknown format %q", file.Format)
	}
	// Loads case policies, so that case limits apply only to the operation under test.
	loader, err := paritySetup(parityClient{SupportedMajor: 1, MaxInputBytes: 65536, MaxListLength: 256})
	if err != nil {
		t.Fatalf("loader: %v", err)
	}
	defer func() { _ = loader.Close() }()

	executed, skipped := 0, 0
	targets := []string{"rust", "python", "go", "wasm"}
	for _, tc := range file.Cases {
		for target := range tc.Skips {
			if !slices.Contains(targets, target) {
				t.Fatalf("%s: unknown target %q", tc.ID, target)
			}
		}
		if _, ok := tc.Skips["go"]; ok {
			skipped++
			continue
		}
		executed++
		t.Run(tc.ID, func(t *testing.T) {
			client, err := paritySetup(tc.Client)
			if err != nil {
				t.Fatalf("Init: %v", err)
			}
			defer func() { _ = client.Close() }()
			var policy *cr.Policy
			if tc.Policy != nil {
				if policy, err = loader.LoadPolicy(tc.Policy); err != nil {
					t.Fatalf("case policy: %v", err)
				}
				defer func() { _ = policy.Close() }()
			}
			actual, err := runParityCase(t, client, policy, tc)
			if err != nil {
				var sdkErr *cr.SDKError
				if !errors.As(err, &sdkErr) {
					t.Fatalf("unexpected error: %v", err)
				}
				actual = map[string]any{"error": sdkErr.Code}
				if len(sdkErr.BlockedBy) > 0 {
					actual["blockedBy"] = sdkErr.BlockedBy
				}
			}
			if got, want := asJSON(t, actual), asJSON(t, tc.Expect); !reflect.DeepEqual(got, want) {
				t.Errorf("got %v want %v", got, want)
			}
		})
	}
	if executed+skipped != file.CaseCount || executed+skipped != len(file.Cases) {
		t.Fatalf("executed %d and skipped %d of %d cases", executed, skipped, file.CaseCount)
	}
}
