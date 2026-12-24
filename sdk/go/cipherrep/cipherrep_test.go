package cipherrep_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	cr "github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep"
)

func defaultConfig() cr.ClientConfig {
	return cr.ClientConfig{
		SupportedMajor:      1,
		KnownCriticalFields: []string{"policy-id", "audience"},
		Capabilities:        []string{"clock", "storage"},
		Limits: cr.ResourceLimits{
			MaxInputBytes: 1024 * 1024,
			MaxListLength: 10_000,
		},
	}
}

const samplePolicy = `{
  "policy_id": "market-trade-v1",
  "domain_id": "marketplace.trade",
  "audience_id": "verifier-1",
  "allowed_suites": ["suite-a", "suite-b"],
  "threshold": 90,
  "minimum_count": 20,
  "max_snapshot_age": 100,
  "protocol_major": 1
}`

func TestErrorCodesMatchContractV0(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "contract.v0.json"))
	if err != nil {
		t.Fatalf("read contract.v0.json: %v", err)
	}
	var doc struct {
		ErrorModel struct {
			Codes []struct {
				Code string `json:"code"`
			} `json:"codes"`
		} `json:"errorModel"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal contract: %v", err)
	}
	if len(doc.ErrorModel.Codes) != 22 || len(cr.AllErrorCodes) != 22 {
		t.Fatalf("expected 22 error codes, got contract=%d go=%d", len(doc.ErrorModel.Codes), len(cr.AllErrorCodes))
	}
	for i, c := range doc.ErrorModel.Codes {
		if string(cr.AllErrorCodes[i]) != c.Code {
			t.Fatalf("index %d: got %s want %s", i, cr.AllErrorCodes[i], c.Code)
		}
	}
}

func TestInitNegotiatePolicyAndFreshness(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = cr.HandleRelease(client) }()

	vRes, err := client.NegotiateVersion(1, 3, []string{"policy-id"})
	if err != nil {
		t.Fatalf("NegotiateVersion: %v", err)
	}
	if vRes.Status != cr.StatusContinue || vRes.Reason != nil || vRes.AuthorizesClaim() {
		t.Fatalf("unexpected negotiate result: %+v", vRes)
	}

	policy, err := client.LoadPolicy([]byte(samplePolicy))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	defer func() { _ = policy.Close() }()
	if policy.PolicyID() != "market-trade-v1" {
		t.Fatalf("unexpected policy ID: %s", policy.PolicyID())
	}

	ratings := make([]int64, 20)
	for i := range ratings {
		ratings[i] = 90
	}
	evalOK, err := client.EvaluatePolicy(policy, ratings)
	if err != nil {
		t.Fatalf("EvaluatePolicy: %v", err)
	}
	if evalOK.Status != cr.StatusValid || !evalOK.Mock || evalOK.AuthorizesClaim() {
		t.Fatalf("unexpected evaluate OK: %+v", evalOK)
	}

	ratings[19] = 89
	evalFail, err := client.EvaluatePolicy(policy, ratings)
	if err != nil {
		t.Fatalf("EvaluatePolicy low: %v", err)
	}
	if evalFail.Status != cr.StatusInvalid || evalFail.Reason == nil || *evalFail.Reason != cr.CodePolicyMismatch {
		t.Fatalf("unexpected evaluate fail: %+v", evalFail)
	}

	bindOK, err := client.CheckPolicyBinding(policy, cr.PresentedBinding{
		PolicyID:   "market-trade-v1",
		DomainID:   "marketplace.trade",
		SuiteID:    "suite-a",
		AudienceID: "verifier-1",
	})
	if err != nil || bindOK.Status != cr.StatusContinue {
		t.Fatalf("CheckPolicyBinding: res=%+v err=%v", bindOK, err)
	}

	freshOK, err := client.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-new",
	}, 1500, []string{"c-old"})
	if err != nil || freshOK.Status != cr.StatusContinue {
		t.Fatalf("CheckFreshness ok: res=%+v err=%v", freshOK, err)
	}

	replayed, err := client.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-old",
	}, 1500, []string{"c-old"})
	if err != nil || replayed.Status != cr.StatusInvalid || replayed.Reason == nil || *replayed.Reason != cr.CodeReplayedChallenge {
		t.Fatalf("CheckFreshness replay: res=%+v err=%v", replayed, err)
	}
}

func TestLifecycleAndErrorSentinels(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	res, err := client.LifecycleApplyEvent(cr.LifecycleEvent{
		Machine:      cr.MachineAuthorization,
		CurrentState: "created",
		Event:        "issued",
	})
	if err != nil || res.NextState != "issued" || res.IdempotentReplay {
		t.Fatalf("LifecycleApplyEvent issued: res=%+v err=%v", res, err)
	}

	_, err = client.LifecycleApplyEvent(cr.LifecycleEvent{
		Machine:      cr.MachineAuthorization,
		CurrentState: "consumed",
		Event:        "consumed",
	})
	if !errors.Is(err, cr.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	var sdkErr *cr.SDKError
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeAuthorizationAlreadyConsumed {
		t.Fatalf("expected AUTHORIZATION_ALREADY_CONSUMED, got %+v", err)
	}

	// Duplicate JSON key rejected with ErrInvalidInput
	dup := []byte(`{"policy_id":"a","policy_id":"b","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":1,"max_snapshot_age":0}`)
	_, err = client.LoadPolicy(dup)
	if !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for duplicate key, got %v", err)
	}

	// Safe int overflow rejected with CodeInvalidEncoding (AUD-015 parity)
	_, err = client.NegotiateVersion(cr.MaxSafeInt+1, 0, nil)
	if !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsafe int, got %v", err)
	}
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for unsafe int in NegotiateVersion, got %+v", err)
	}

	// Undecided B15 lifecycle machines (snapshot, presentation) fail closed
	for _, ev := range []cr.LifecycleEvent{
		{Machine: cr.MachineSnapshot, CurrentState: "collecting", Event: "committed"},
		{Machine: cr.MachinePresentation, CurrentState: "requested", Event: "generated"},
	} {
		_, err = client.LifecycleApplyEvent(ev)
		if !errors.Is(err, cr.ErrCapabilityUnavailable) {
			t.Fatalf("expected ErrCapabilityUnavailable for %s, got %v", ev.Machine, err)
		}
		var bErr *cr.SDKError
		if !errors.As(err, &bErr) || bErr.Code != cr.CodeCapabilityUnavailable || len(bErr.BlockedBy) != 1 || bErr.BlockedBy[0] != "B15" {
			t.Fatalf("expected CAPABILITY_UNAVAILABLE blocked by B15 for %s, got %+v", ev.Machine, err)
		}
	}

	// Close & use-after-close
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, err = client.NegotiateVersion(1, 0, nil)
	if !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput after Close, got %v", err)
	}
}

func TestEmbeddedNulInvalidUTF8AndLimits(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()
	policy, err := client.LoadPolicy([]byte(samplePolicy))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	defer func() { _ = policy.Close() }()

	// AUD-006: embedded NUL in policy binding must be rejected with INVALID_ENCODING, NEVER CONTINUE
	_, err = client.CheckPolicyBinding(policy, cr.PresentedBinding{
		PolicyID:   "market-trade-v1\x00spoofed",
		DomainID:   "marketplace.trade",
		SuiteID:    "suite-a",
		AudienceID: "verifier-1",
	})
	var sdkErr *cr.SDKError
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for NUL policy_id, got %v", err)
	}

	// AUD-006: embedded NUL in challenge_id must be rejected with INVALID_ENCODING, NEVER collide with "c-old"
	_, err = client.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-old\x00distinct",
	}, 1500, []string{"c-old"})
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for NUL challenge_id, got %v", err)
	}

	// AUD-006: invalid UTF-8 string rejected before C.CString
	_, err = client.CheckPolicyBinding(policy, cr.PresentedBinding{
		PolicyID:   "bad-\xff-utf8",
		DomainID:   "marketplace.trade",
		SuiteID:    "suite-a",
		AudienceID: "verifier-1",
	})
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for invalid UTF-8, got %v", err)
	}

	// AUD-006: embedded NUL in policy JSON rejected at LoadPolicy
	nulPolicy := []byte(`{"policy_id":"market-trade-v1\u0000spoofed","domain_id":"d","audience_id":"v","allowed_suites":["s"],"threshold":50,"minimum_count":1,"max_snapshot_age":0}`)
	_, err = client.LoadPolicy(nulPolicy)
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for NUL in policy JSON, got %v", err)
	}

	// AUD-015: unsafe integers in EvaluatePolicy & CheckFreshness return INVALID/INVALID_ENCODING
	evUnsafe, err := client.EvaluatePolicy(policy, []int64{cr.MaxSafeInt + 1})
	if err != nil || evUnsafe.Status != cr.StatusInvalid || evUnsafe.Reason == nil || *evUnsafe.Reason != cr.CodeInvalidEncoding {
		t.Fatalf("EvaluatePolicy unsafe int: res=%+v err=%v", evUnsafe, err)
	}
	frUnsafe, err := client.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-new",
	}, cr.MaxSafeInt+1, nil)
	if err != nil || frUnsafe.Status != cr.StatusInvalid || frUnsafe.Reason == nil || *frUnsafe.Reason != cr.CodeInvalidEncoding {
		t.Fatalf("CheckFreshness unsafe int: res=%+v err=%v", frUnsafe, err)
	}

	// AUD-007: seenChallenges exceeding max_list_length fails closed
	tightCfg := defaultConfig()
	tightCfg.Limits.MaxListLength = 2
	tightClient, err := cr.Init(tightCfg)
	if err != nil {
		t.Fatalf("Init tight: %v", err)
	}
	defer func() { _ = tightClient.Close() }()
	_, err = tightClient.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-new",
	}, 1500, []string{"c-1", "c-2", "c-3"})
	if !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when seenChallenges exceeds maxListLength, got %v", err)
	}
}

func TestBlockedD3D4OperationsFailClosed(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()
	policy, err := client.LoadPolicy([]byte(samplePolicy))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	defer func() { _ = policy.Close() }()

	_, err = client.VerifyPresentation(policy, cr.PresentationInput{
		Presentation: []byte("opaque"),
		Challenge:    []byte("nonce"),
		Audience:     "verifier-1",
		Snapshot: cr.SnapshotRef{
			SnapshotID:    "snap-1",
			Epoch:         1,
			PolicyVersion: "v1",
		},
		NowUnixSeconds: 1700000000,
	})
	if !errors.Is(err, cr.ErrCapabilityUnavailable) {
		t.Fatalf("VerifyPresentation expected ErrCapabilityUnavailable, got %v", err)
	}

	_, err = client.ValidateCredential(cr.CredentialInput{
		CredentialBytes: []byte("opaque"),
	})
	if !errors.Is(err, cr.ErrCapabilityUnavailable) {
		t.Fatalf("ValidateCredential expected ErrCapabilityUnavailable, got %v", err)
	}
}

func TestConformanceMatchesAllFixtures(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "..", "tests", "fixtures")
	var files []string
	err := filepath.WalkDir(fixturesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "schema" {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk fixtures: %v", err)
	}
	sort.Strings(files)
	if len(files) != 177 {
		t.Fatalf("expected 177 fixtures, found %d", len(files))
	}

	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var doc struct {
			FixtureID string `json:"fixture_id"`
			Profile   string `json:"profile"`
			Expected  struct {
				Status     string  `json:"status"`
				Reason     *string `json:"reason"`
				FinalState *string `json:"final_state"`
			} `json:"expected"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		got, err := client.ConformanceRun(doc.Profile, raw)
		if err != nil {
			t.Fatalf("ConformanceRun %s: %v", path, err)
		}
		if got.FixtureID != doc.FixtureID {
			t.Fatalf("%s: fixture_id got %q want %q", path, got.FixtureID, doc.FixtureID)
		}
		if string(got.Status) != doc.Expected.Status {
			t.Fatalf("%s: status got %q want %q", path, got.Status, doc.Expected.Status)
		}
		gotReason := ""
		if got.Reason != nil {
			gotReason = string(*got.Reason)
		}
		wantReason := ""
		if doc.Expected.Reason != nil {
			wantReason = *doc.Expected.Reason
		}
		if gotReason != wantReason {
			t.Fatalf("%s: reason got %q want %q", path, gotReason, wantReason)
		}
		gotFinal := ""
		if got.FinalState != nil {
			gotFinal = *got.FinalState
		}
		wantFinal := ""
		if doc.Expected.FinalState != nil {
			wantFinal = *doc.Expected.FinalState
		}
		if gotFinal != wantFinal {
			t.Fatalf("%s: final_state got %q want %q", path, gotFinal, wantFinal)
		}
	}
}

func TestEvaluatePipelineStagesPrecedenceAndSecurity(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	policy, err := client.LoadPolicy([]byte(samplePolicy))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	defer func() { _ = policy.Close() }()

	ratings := make([]int64, 20)
	for i := range ratings {
		ratings[i] = 90
	}
	base := cr.PipelineInput{
		Version: cr.VersionClaim{
			Major:          1,
			Minor:          0,
			CriticalFields: []string{"policy-id"},
		},
		PresentedBinding: cr.PresentedBinding{
			PolicyID:   "market-trade-v1",
			DomainID:   "marketplace.trade",
			SuiteID:    "suite-a",
			AudienceID: "verifier-1",
		},
		Presentation: cr.FreshnessPresentation{
			IssuedAt:     1000,
			ExpiresAt:    2000,
			SnapshotTime: 1450,
			ChallengeID:  "c-new",
		},
		Now: 1500,
		LifecycleTraces: []cr.PipelineLifecycleTrace{
			{Machine: cr.MachineAuthorization, Events: []string{"issued", "consumed"}},
			{Machine: cr.MachineContribution, Events: []string{"validated", "included"}},
		},
		Ratings: ratings,
	}

	// 1. All-pass yields StatusContinue (never StatusValid) and never authorizes a claim
	okRes, err := client.EvaluatePipeline(policy, base, []string{"c-old"})
	if err != nil {
		t.Fatalf("EvaluatePipeline pass: %v", err)
	}
	if okRes.Status != cr.StatusContinue || okRes.Reason != nil || !okRes.Mock || okRes.AuthorizesClaim() {
		t.Fatalf("unexpected pipeline pass result: %+v", okRes)
	}

	// 2. Version failure precedes policy/freshness/lifecycle/arithmetic
	badVer := base
	badVer.Version.Major = 2
	badVer.PresentedBinding.AudienceID = "wrong-aud"
	badVer.Now = 2500
	rVer, err := client.EvaluatePipeline(policy, badVer, []string{"c-old"})
	if err != nil || rVer.Status != cr.StatusUnsupported || rVer.Reason == nil || *rVer.Reason != cr.CodeUnsupportedVersion {
		t.Fatalf("expected UNSUPPORTED/UNSUPPORTED_VERSION, got res=%+v err=%v", rVer, err)
	}

	// 3. Policy binding failure precedes freshness
	badSuite := base
	badSuite.PresentedBinding.SuiteID = "suite-x"
	badSuite.Now = 2500
	rSuite, err := client.EvaluatePipeline(policy, badSuite, []string{"c-old"})
	if err != nil || rSuite.Status != cr.StatusUnsupported || rSuite.Reason == nil || *rSuite.Reason != cr.CodeUnsupportedSuite {
		t.Fatalf("expected UNSUPPORTED/UNSUPPORTED_SUITE, got res=%+v err=%v", rSuite, err)
	}

	// 4. Freshness replay failure precedes lifecycle/arithmetic
	replayed := base
	replayed.Presentation.ChallengeID = "c-old"
	replayed.Ratings = make([]int64, 20)
	rRep, err := client.EvaluatePipeline(policy, replayed, []string{"c-old"})
	if err != nil || rRep.Status != cr.StatusInvalid || rRep.Reason == nil || *rRep.Reason != cr.CodeReplayedChallenge {
		t.Fatalf("expected INVALID/REPLAYED_CHALLENGE, got res=%+v err=%v", rRep, err)
	}

	// 5. Lifecycle duplicate authorization precedes arithmetic
	dupLC := base
	dupLC.LifecycleTraces = []cr.PipelineLifecycleTrace{
		{Machine: cr.MachineAuthorization, Events: []string{"issued", "consumed", "consumed"}},
	}
	dupLC.Ratings = make([]int64, 20)
	rLC, err := client.EvaluatePipeline(policy, dupLC, []string{"c-old"})
	if err != nil || rLC.Status != cr.StatusInvalid || rLC.Reason == nil || *rLC.Reason != cr.CodeDuplicateAuthorization {
		t.Fatalf("expected INVALID/DUPLICATE_AUTHORIZATION, got res=%+v err=%v", rLC, err)
	}

	// B15 undecided machine in pipeline trace fails closed with ErrCapabilityUnavailable
	b15In := base
	b15In.LifecycleTraces = []cr.PipelineLifecycleTrace{
		{Machine: cr.MachineSnapshot, Events: []string{"committed"}},
	}
	_, err = client.EvaluatePipeline(policy, b15In, []string{"c-old"})
	var sdkErr *cr.SDKError
	if !errors.Is(err, cr.ErrCapabilityUnavailable) || !errors.As(err, &sdkErr) ||
		sdkErr.Code != cr.CodeCapabilityUnavailable || len(sdkErr.BlockedBy) != 1 || sdkErr.BlockedBy[0] != "B15" {
		t.Fatalf("expected CAPABILITY_UNAVAILABLE blocked by B15, got %v", err)
	}

	// 6. Arithmetic failure surfaces when earlier gates pass
	lowRatings := make([]int64, 20)
	copy(lowRatings, ratings)
	lowRatings[19] = 89
	lowArith := base
	lowArith.Ratings = lowRatings
	rArith, err := client.EvaluatePipeline(policy, lowArith, []string{"c-old"})
	if err != nil || rArith.Status != cr.StatusInvalid || rArith.Reason == nil || *rArith.Reason != cr.CodePolicyMismatch {
		t.Fatalf("expected INVALID/POLICY_MISMATCH, got res=%+v err=%v", rArith, err)
	}

	// Unsafe integer maps to INVALID / INVALID_ENCODING
	unsafeIn := base
	unsafeIn.Now = cr.MaxSafeInt + 1
	rUnsafe, err := client.EvaluatePipeline(policy, unsafeIn, nil)
	if err != nil || rUnsafe.Status != cr.StatusInvalid || rUnsafe.Reason == nil || *rUnsafe.Reason != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID/INVALID_ENCODING on unsafe int, got res=%+v err=%v", rUnsafe, err)
	}

	// AUD-006: embedded NUL and invalid UTF-8 rejected with CodeInvalidEncoding
	nulPol := base
	nulPol.PresentedBinding.PolicyID = "market-trade-v1\x00spoof"
	_, err = client.EvaluatePipeline(policy, nulPol, nil)
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for NUL policy_id, got %v", err)
	}

	_, err = client.EvaluatePipeline(policy, base, []string{"c-old\x00extra"})
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for NUL seen_challenges, got %v", err)
	}

	badUTF8 := base
	badUTF8.Version.CriticalFields = []string{"bad-\xff-utf8"}
	_, err = client.EvaluatePipeline(policy, badUTF8, nil)
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for invalid UTF-8 critical field, got %v", err)
	}

	// AUD-007: MaxListLength enforced on seenChallenges & ratings
	tightCfg := defaultConfig()
	tightCfg.Limits.MaxListLength = 2
	tightClient, err := cr.Init(tightCfg)
	if err != nil {
		t.Fatalf("Init tight: %v", err)
	}
	defer func() { _ = tightClient.Close() }()

	smallIn := base
	smallIn.Version.CriticalFields = nil
	smallIn.LifecycleTraces = nil
	smallIn.Ratings = []int64{90, 95}
	_, err = tightClient.EvaluatePipeline(policy, smallIn, []string{"c-1", "c-2", "c-3"})
	if !errors.Is(err, cr.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when seenChallenges exceeds maxListLength, got %v", err)
	}
}

func TestEvaluateRetentionAndEvidencePreservation(t *testing.T) {
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Conversational AfterSend before boundary -> retained, early purge rejected
	before, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterSend, TTL: 60},
		SentAt:          1000,
		Now:             1059,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil {
		t.Fatalf("EvaluateRetention before: %v", err)
	}
	if before.Status != cr.StatusContinue || before.Reason != nil || !before.Mock || before.AuthorizesClaim() ||
		before.State == nil || *before.State != cr.RetentionStateRetained {
		t.Fatalf("unexpected before result: %+v", before)
	}

	earlyPurge, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterSend, TTL: 60},
		SentAt:          1000,
		Now:             1059,
		RequestedAction: cr.RetentionActionPurge,
	})
	if err != nil || earlyPurge.Status != cr.StatusInvalid || earlyPurge.Reason == nil ||
		*earlyPurge.Reason != cr.CodeInvalidTransition || earlyPurge.State != nil {
		t.Fatalf("unexpected earlyPurge result: res=%+v err=%v", earlyPurge, err)
	}

	// AfterSend at boundary -> eligible & purged
	eligible, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterSend, TTL: 60},
		SentAt:          1000,
		Now:             1060,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil || eligible.Status != cr.StatusContinue || eligible.State == nil ||
		*eligible.State != cr.RetentionStateExpiredPurgeEligible {
		t.Fatalf("unexpected eligible result: res=%+v err=%v", eligible, err)
	}

	purged, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterSend, TTL: 60},
		SentAt:          1000,
		Now:             1060,
		RequestedAction: cr.RetentionActionPurge,
	})
	if err != nil || purged.Status != cr.StatusContinue || purged.State == nil ||
		*purged.State != cr.RetentionStatePurged {
		t.Fatalf("unexpected purged result: res=%+v err=%v", purged, err)
	}

	// AfterRead: unread stays retained, read + ttl purges
	arUnread, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterRead, TTL: 30},
		SentAt:          1000,
		ReadAt:          nil,
		Now:             5000,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil || arUnread.Status != cr.StatusContinue || arUnread.State == nil ||
		*arUnread.State != cr.RetentionStateRetained {
		t.Fatalf("unexpected arUnread result: res=%+v err=%v", arUnread, err)
	}

	readTick := int64(1020)
	arPurge, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterRead, TTL: 30},
		SentAt:          1000,
		ReadAt:          &readTick,
		Now:             1050,
		RequestedAction: cr.RetentionActionPurge,
	})
	if err != nil || arPurge.Status != cr.StatusContinue || arPurge.State == nil ||
		*arPurge.State != cr.RetentionStatePurged {
		t.Fatalf("unexpected arPurge result: res=%+v err=%v", arPurge, err)
	}

	// ReputationEvidence: NoExpiry evaluate retained; expiry policy or purge -> INVALID / POLICY_MISMATCH
	evEval, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassReputationEvidence,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          1000,
		Now:             5000,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil || evEval.Status != cr.StatusContinue || evEval.State == nil ||
		*evEval.State != cr.RetentionStateRetained {
		t.Fatalf("unexpected evEval result: res=%+v err=%v", evEval, err)
	}

	evExpiry, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassReputationEvidence,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterRead, TTL: 30},
		SentAt:          1000,
		ReadAt:          &readTick,
		Now:             5000,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil || evExpiry.Status != cr.StatusInvalid || evExpiry.Reason == nil ||
		*evExpiry.Reason != cr.CodePolicyMismatch || evExpiry.State != nil {
		t.Fatalf("unexpected evExpiry result: res=%+v err=%v", evExpiry, err)
	}

	evPurge, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassReputationEvidence,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          1000,
		Now:             5000,
		RequestedAction: cr.RetentionActionPurge,
	})
	if err != nil || evPurge.Status != cr.StatusInvalid || evPurge.Reason == nil ||
		*evPurge.Reason != cr.CodePolicyMismatch || evPurge.State != nil {
		t.Fatalf("unexpected evPurge result: res=%+v err=%v", evPurge, err)
	}

	// Unsafe int -> INVALID / INVALID_ENCODING
	unsafeRet, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          cr.MaxSafeInt + 1,
		Now:             cr.MaxSafeInt + 1,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil || unsafeRet.Status != cr.StatusInvalid || unsafeRet.Reason == nil ||
		*unsafeRet.Reason != cr.CodeInvalidEncoding {
		t.Fatalf("unexpected unsafeRet result: res=%+v err=%v", unsafeRet, err)
	}

	// AUD-006: embedded NUL & invalid UTF-8 rejected with CodeInvalidEncoding
	var sdkErr *cr.SDKError
	_, err = client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClass("conversational_message\x00x"),
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          1000,
		Now:             1000,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for NUL record_class, got %v", err)
	}

	_, err = client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          1000,
		Now:             1000,
		RequestedAction: cr.RetentionAction("evaluate-\xff"),
	})
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidEncoding {
		t.Fatalf("expected INVALID_ENCODING for invalid UTF-8 action, got %v", err)
	}

	// W4-AUD-015: ExpiryModeNoExpiry with non-zero TTL fails closed with INVALID / INVALID_ENCODING
	for _, badTTL := range []int64{60, -1, cr.MaxSafeInt + 1} {
		badNoExp, err := client.EvaluateRetention(cr.RetentionInput{
			RecordClass:     cr.RecordClassConversationalMessage,
			Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry, TTL: badTTL},
			SentAt:          1000,
			Now:             1500,
			RequestedAction: cr.RetentionActionEvaluate,
		})
		if err != nil || badNoExp.Status != cr.StatusInvalid || badNoExp.Reason == nil ||
			*badNoExp.Reason != cr.CodeInvalidEncoding || badNoExp.State != nil {
			t.Fatalf("expected INVALID/INVALID_ENCODING for NoExpiry with TTL=%d, got res=%+v err=%v", badTTL, badNoExp, err)
		}
	}
}

func TestWave4SecurityRegressions(t *testing.T) {
	cfg := defaultConfig()
	cfg.Limits.MaxListLength = 64
	client, err := cr.Init(cfg)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer client.Close()

	policy, err := client.LoadPolicy([]byte(samplePolicy))
	if err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}
	defer policy.Close()

	// W4-AUD-005: Quadratic empty lifecycle events (maxList traces x maxList empty events) fail closed.
	emptyEvents := make([]string, 64)
	traces := make([]cr.PipelineLifecycleTrace, 64)
	for i := range traces {
		traces[i] = cr.PipelineLifecycleTrace{
			Machine: cr.MachineAuthorization,
			Events:  emptyEvents,
		}
	}
	_, err = client.EvaluatePipeline(policy, cr.PipelineInput{
		Version: cr.VersionClaim{Major: 1, Minor: 0, CriticalFields: []string{"policy-id"}},
		PresentedBinding: cr.PresentedBinding{
			PolicyID:   "market-trade-v1",
			DomainID:   "marketplace.trade",
			SuiteID:    "suite-a",
			AudienceID: "verifier-1",
		},
		Presentation: cr.FreshnessPresentation{
			IssuedAt:     1000,
			ExpiresAt:    2000,
			SnapshotTime: 1450,
			ChallengeID:  "c-new",
		},
		Now:             1500,
		LifecycleTraces: traces,
		Ratings:         []int64{90, 95},
	}, nil)
	var sdkErr *cr.SDKError
	if !errors.As(err, &sdkErr) || sdkErr.Code != cr.CodeInvalidInput {
		t.Fatalf("expected INVALID_INPUT for quadratic empty lifecycle events, got %v", err)
	}

	// W4-AUD-015: Blocked D3/D4 operations fail closed with large opaque slices without C payload copy.
	large := make([]byte, 1<<20)
	_, err = client.VerifyPresentation(policy, cr.PresentationInput{
		Presentation: large,
		Challenge:    large[:1024],
		Audience:     "verifier-1",
		Snapshot: cr.SnapshotRef{
			SnapshotID:    "snap-1",
			Epoch:         1,
			PolicyVersion: "v1",
		},
		NowUnixSeconds: 1700000000,
	})
	if !errors.Is(err, cr.ErrCapabilityUnavailable) {
		t.Fatalf("VerifyPresentation expected ErrCapabilityUnavailable, got %v", err)
	}

	_, err = client.ValidateCredential(cr.CredentialInput{CredentialBytes: large})
	if !errors.Is(err, cr.ErrCapabilityUnavailable) {
		t.Fatalf("ValidateCredential expected ErrCapabilityUnavailable, got %v", err)
	}
}

func TestEvaluateDiversityMatchesDiversityFixtures(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "tests", "fixtures", "diversity", "*.json"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()

	ran := 0
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var doc struct {
			ID    string `json:"fixture_id"`
			Input struct {
				Policy struct {
					MinUnique int64 `json:"min_unique_counterparties"`
					RepeatK   int64 `json:"repeat_k"`
					MinRepeat int64 `json:"min_repeat_counterparties"`
					Cap       int64 `json:"per_counterparty_cap"`
					MinDepth  int64 `json:"min_saturated_depth"`
					MinTotal  int64 `json:"min_total_ratings"`
				} `json:"policy"`
				Contributions json.RawMessage `json:"contributions"`
			} `json:"input"`
			Expected struct {
				Status string `json:"status"`
				Reason string `json:"reason"`
			} `json:"expected"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var rows []struct {
			ID         string `json:"counterparty_id"`
			Rating     int64  `json:"rating"`
			Provenance string `json:"provenance"`
		}
		if json.Unmarshal(doc.Input.Contributions, &rows) != nil {
			continue // not expressible through the typed API
		}
		contribs := make([]cr.DiversityContribution, len(rows))
		for i, r := range rows {
			contribs[i] = cr.DiversityContribution{CounterpartyID: r.ID, Rating: r.Rating, Provenance: cr.Provenance(r.Provenance)}
		}
		pol := doc.Input.Policy
		res, err := client.EvaluateDiversity(contribs, cr.DiversityPolicy{
			MinUniqueCounterparties: pol.MinUnique, RepeatK: pol.RepeatK,
			MinRepeatCounterparties: pol.MinRepeat, PerCounterpartyCap: pol.Cap,
			MinSaturatedDepth: pol.MinDepth, MinTotalRatings: pol.MinTotal,
		})
		if err != nil {
			t.Fatalf("%s: %v", doc.ID, err)
		}
		reason := ""
		if res.Reason != nil {
			reason = string(*res.Reason)
		}
		if string(res.Status) != doc.Expected.Status || reason != doc.Expected.Reason || !res.Mock || res.AuthorizesClaim() {
			t.Errorf("%s: got %s/%s, want %s/%s", doc.ID, res.Status, reason, doc.Expected.Status, doc.Expected.Reason)
		}
		ran++
	}
	if ran != 21 {
		t.Fatalf("expected 21 typed fixtures, ran %d", ran)
	}
}

func TestEvaluateDiversityMetricsLimitsAndRedaction(t *testing.T) {
	rows := []cr.DiversityContribution{
		{CounterpartyID: "cp-a", Rating: 90, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-a", Rating: 90, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-b", Rating: 0, Provenance: cr.ProvenanceNative},
	}
	policy := cr.DiversityPolicy{2, 2, 1, 1, 2, 3}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(format, rows), "cp-a") {
			t.Errorf("counterparty id leaked through %s", format)
		}
	}
	client, err := cr.Init(defaultConfig())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = client.Close() }()
	res, err := client.EvaluateDiversity(rows, policy)
	if err != nil {
		t.Fatalf("EvaluateDiversity: %v", err)
	}
	if res.UniqueCounterparties != 2 || res.RepeatCounterparties != 1 || res.SaturatedDepth != 2 || res.TotalRatings != 3 {
		t.Errorf("unexpected metrics: %+v", res)
	}
	nul := []cr.DiversityContribution{{CounterpartyID: "cp\x00a", Rating: 1, Provenance: cr.ProvenanceNative}}
	if _, err := client.EvaluateDiversity(nul, policy); !errors.Is(err, cr.ErrInvalidInput) {
		t.Errorf("embedded NUL: got %v", err)
	}
	cfg := cr.ClientConfig{SupportedMajor: 1, Limits: cr.ResourceLimits{MaxInputBytes: 64, MaxListLength: 1}}
	tight, err := cr.Init(cfg)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = tight.Close() }()
	if _, err := tight.EvaluateDiversity(rows, policy); !errors.Is(err, cr.ErrInvalidInput) {
		t.Errorf("list limit: got %v", err)
	}
}

// sdk/c/cipherrep.h is the source of truth; the module copy must not drift.
func TestHeaderMatchesC(t *testing.T) {
	want, err := os.ReadFile("../../c/cipherrep.h")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("sdk/c is not present outside the repository")
	}
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("cipherrep.h")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("cipherrep.h differs from sdk/c/cipherrep.h; copy the sdk/c file over it")
	}
}

func TestSDKErrorTextWithoutMessage(t *testing.T) {
	err := &cr.SDKError{Code: cr.CodeCapabilityUnavailable, Category: cr.CategoryCapabilityUnavailable}
	if got, want := err.Error(), "CAPABILITY_UNAVAILABLE [CAPABILITY_UNAVAILABLE]"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	err.BlockedBy = []string{"B15"}
	if got, want := err.Error(), "CAPABILITY_UNAVAILABLE [CAPABILITY_UNAVAILABLE] (blocked by [B15])"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	err.Message = "why"
	if got, want := err.Error(), "CAPABILITY_UNAVAILABLE [CAPABILITY_UNAVAILABLE] (blocked by [B15]): why"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}
