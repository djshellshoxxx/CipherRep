// Standalone external Go consumer for the CipherRep Go cgo SDK (NONCRYPTOGRAPHIC / MOCK).
//
// Consumes only github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep and prints
// a machine-readable JSON summary with "mode": "MOCK". Never authorizes real
// claims; D3/D4 operations always fail closed with ErrCapabilityUnavailable.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	cr "github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep"
)

type summaryOutput struct {
	Consumer                      string `json:"consumer"`
	Mode                          string `json:"mode"`
	AuthorizesClaim               bool   `json:"authorizes_claim"`
	VersionGate                   string `json:"version_gate"`
	PolicyID                      string `json:"policy_id"`
	R0PassStatus                  string `json:"r0_pass_status"`
	R0PassMock                    bool   `json:"r0_pass_mock"`
	R0PassAuthorizesClaim         bool   `json:"r0_pass_authorizes_claim"`
	R0FailReason                  string `json:"r0_fail_reason"`
	PolicyBinding                 string `json:"policy_binding"`
	Freshness                     string `json:"freshness"`
	ReplayDetected                bool   `json:"replay_detected"`
	LifecycleNextState            string `json:"lifecycle_next_state"`
	LifecycleDoubleConsumeBlocked bool   `json:"lifecycle_double_consume_blocked"`
	LifecycleReplayFinalState     string `json:"lifecycle_replay_final_state"`
	PipelineStatus                string `json:"pipeline_status"`
	DiversityGate                 string `json:"diversity_gate"`
	ConversationalPurged          bool   `json:"conversational_purged"`
	EvidencePreserved             bool   `json:"evidence_preserved"`
	D3D4Blocked                   bool   `json:"d3_d4_blocked"`
	VerifyPresentationCode        string `json:"verify_presentation_code"`
	ValidateCredentialCode        string `json:"validate_credential_code"`
}

func require(cond bool, msg string) error {
	if !cond {
		return errors.New(msg)
	}
	return nil
}

func run() (summaryOutput, error) {
	cfg := cr.ClientConfig{
		SupportedMajor:      1,
		KnownCriticalFields: []string{"policy-id", "audience"},
		Capabilities:        []string{"clock", "storage"},
		Limits: cr.ResourceLimits{
			MaxInputBytes: 1024 * 1024,
			MaxListLength: 10_000,
		},
	}
	client, err := cr.Init(cfg)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("Init failed: %w", err)
	}
	defer func() { _ = cr.HandleRelease(client) }()

	ver, err := client.NegotiateVersion(1, 0, []string{"policy-id"})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("NegotiateVersion failed: %w", err)
	}
	if err := require(ver.Status == cr.StatusContinue && ver.Reason == nil && !ver.AuthorizesClaim(), "version gate failed"); err != nil {
		return summaryOutput{}, err
	}

	const policyJSON = `{
		"policy_id": "market-trade-v1",
		"domain_id": "marketplace.trade",
		"audience_id": "verifier-1",
		"allowed_suites": ["suite-a", "suite-b"],
		"threshold": 90,
		"minimum_count": 20,
		"max_snapshot_age": 100,
		"protocol_major": 1
	}`
	policy, err := client.LoadPolicy([]byte(policyJSON))
	if err != nil {
		return summaryOutput{}, fmt.Errorf("LoadPolicy failed: %w", err)
	}
	defer func() { _ = policy.Close() }()
	if err := require(policy.PolicyID() == "market-trade-v1", "unexpected policy_id"); err != nil {
		return summaryOutput{}, err
	}

	// MOCK R0 pass & fail
	ratingsPass := make([]int64, 20)
	for i := range ratingsPass {
		ratingsPass[i] = 90
	}
	r0Pass, err := client.EvaluatePolicy(policy, ratingsPass)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluatePolicy pass failed: %w", err)
	}
	if err := require(r0Pass.Status == cr.StatusValid && r0Pass.Mock && !r0Pass.AuthorizesClaim(), "expected MOCK R0 pass"); err != nil {
		return summaryOutput{}, err
	}

	ratingsFail := append([]int64(nil), ratingsPass...)
	ratingsFail[19] = 89
	r0Fail, err := client.EvaluatePolicy(policy, ratingsFail)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluatePolicy fail failed: %w", err)
	}
	if err := require(r0Fail.Status == cr.StatusInvalid && r0Fail.Reason != nil && *r0Fail.Reason == cr.CodePolicyMismatch && r0Fail.Mock, "expected MOCK R0 fail with POLICY_MISMATCH"); err != nil {
		return summaryOutput{}, err
	}

	// Policy binding
	binding := cr.PresentedBinding{
		PolicyID:   "market-trade-v1",
		DomainID:   "marketplace.trade",
		SuiteID:    "suite-a",
		AudienceID: "verifier-1",
	}
	bindRes, err := client.CheckPolicyBinding(policy, binding)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("CheckPolicyBinding failed: %w", err)
	}
	if err := require(bindRes.Status == cr.StatusContinue && !bindRes.AuthorizesClaim(), "policy binding failed"); err != nil {
		return summaryOutput{}, err
	}

	// Freshness + replay detection
	freshPres := cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-new",
	}
	freshRes, err := client.CheckFreshness(policy, freshPres, 1500, []string{"c-old"})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("CheckFreshness failed: %w", err)
	}
	if err := require(freshRes.Status == cr.StatusContinue && !freshRes.AuthorizesClaim(), "freshness check failed"); err != nil {
		return summaryOutput{}, err
	}

	replayRes, err := client.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-old",
	}, 1500, []string{"c-old"})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("CheckFreshness replay failed: %w", err)
	}
	replayDetected := replayRes.Status == cr.StatusInvalid && replayRes.Reason != nil && *replayRes.Reason == cr.CodeReplayedChallenge
	if err := require(replayDetected, "replay detection failed"); err != nil {
		return summaryOutput{}, err
	}

	// Lifecycle apply event + double-consume rejection
	step1, err := client.LifecycleApplyEvent(cr.LifecycleEvent{
		Machine:      cr.MachineAuthorization,
		CurrentState: "created",
		Event:        "issued",
	})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("LifecycleApplyEvent step1 failed: %w", err)
	}
	if err := require(step1.NextState == "issued", "expected state 'issued'"); err != nil {
		return summaryOutput{}, err
	}

	step2, err := client.LifecycleApplyEvent(cr.LifecycleEvent{
		Machine:      cr.MachineAuthorization,
		CurrentState: "issued",
		Event:        "consumed",
	})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("LifecycleApplyEvent step2 failed: %w", err)
	}
	if err := require(step2.NextState == "consumed", "expected state 'consumed'"); err != nil {
		return summaryOutput{}, err
	}

	_, err = client.LifecycleApplyEvent(cr.LifecycleEvent{
		Machine:      cr.MachineAuthorization,
		CurrentState: "consumed",
		Event:        "consumed",
	})
	var doubleSDK *cr.SDKError
	doubleBlocked := errors.Is(err, cr.ErrConflict) && errors.As(err, &doubleSDK) && doubleSDK.Code == cr.CodeAuthorizationAlreadyConsumed
	if err := require(doubleBlocked, "expected AUTHORIZATION_ALREADY_CONSUMED"); err != nil {
		return summaryOutput{}, err
	}

	// Lifecycle replay (contribution valid path + authorization double-consume rejection)
	replayOK, err := client.LifecycleReplay(cr.MachineContribution, []string{"validated", "included", "revoked"})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("LifecycleReplay contribution failed: %w", err)
	}
	if err := require(replayOK.Status == cr.StatusContinue && replayOK.Reason == nil && replayOK.FinalState != nil && *replayOK.FinalState == "revoked", "LifecycleReplay contribution did not reach 'revoked'"); err != nil {
		return summaryOutput{}, err
	}

	replayDup, err := client.LifecycleReplay(cr.MachineAuthorization, []string{"issued", "consumed", "consumed"})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("LifecycleReplay double-consume failed: %w", err)
	}
	if err := require(replayDup.Status == cr.StatusInvalid && replayDup.Reason != nil && *replayDup.Reason == cr.CodeDuplicateAuthorization && replayDup.FinalState == nil, "LifecycleReplay double-consume was not rejected with DUPLICATE_AUTHORIZATION"); err != nil {
		return summaryOutput{}, err
	}

	// Noncryptographic P10 pipeline via typed API (must emit CONTINUE, never VALID)
	pipeRes, err := client.EvaluatePipeline(policy, cr.PipelineInput{
		Version: cr.VersionClaim{
			Major:          1,
			Minor:          0,
			CriticalFields: []string{"policy-id"},
		},
		PresentedBinding: binding,
		Presentation:     freshPres,
		Now:              1500,
		LifecycleTraces: []cr.PipelineLifecycleTrace{
			{Machine: cr.MachineAuthorization, Events: []string{"issued", "consumed"}},
		},
		Ratings: ratingsPass,
	}, []string{"c-old"})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluatePipeline failed: %w", err)
	}
	if err := require(pipeRes.Status == cr.StatusContinue && pipeRes.Reason == nil && pipeRes.Mock && !pipeRes.AuthorizesClaim(), "EvaluatePipeline must emit CONTINUE with mock=true and AuthorizesClaim=false"); err != nil {
		return summaryOutput{}, err
	}

	// P11 counterparty diversity & native-provenance eligibility (CONTINUE, never VALID)
	divPolicy := cr.DiversityPolicy{
		MinUniqueCounterparties: 3,
		RepeatK:                 2,
		MinRepeatCounterparties: 2,
		PerCounterpartyCap:      2,
		MinSaturatedDepth:       5,
		MinTotalRatings:         6,
	}
	divContributions := []cr.DiversityContribution{
		{CounterpartyID: "cp-a", Rating: 90, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-a", Rating: 85, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-a", Rating: 80, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-b", Rating: 75, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-b", Rating: 70, Provenance: cr.ProvenanceNative},
		{CounterpartyID: "cp-c", Rating: 65, Provenance: cr.ProvenanceNative},
	}
	divPass, err := client.EvaluateDiversity(divContributions, divPolicy)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluateDiversity pass failed: %w", err)
	}
	if err := require(
		divPass.Status == cr.StatusContinue &&
			divPass.Reason == nil &&
			divPass.Mock &&
			!divPass.AuthorizesClaim() &&
			divPass.UniqueCounterparties == 3 &&
			divPass.RepeatCounterparties == 2 &&
			divPass.SaturatedDepth == 5 &&
			divPass.TotalRatings == 6,
		"EvaluateDiversity did not return expected CONTINUE metrics",
	); err != nil {
		return summaryOutput{}, err
	}

	divExtContribs := append(append([]cr.DiversityContribution(nil), divContributions...), cr.DiversityContribution{
		CounterpartyID: "cp-ext",
		Rating:         100,
		Provenance:     cr.ProvenanceExternal,
	})
	divExt, err := client.EvaluateDiversity(divExtContribs, divPolicy)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluateDiversity external failed: %w", err)
	}
	if err := require(divExt.Status == cr.StatusInvalid && divExt.Reason != nil && *divExt.Reason == cr.CodeInvalidEligibility && divExt.Mock && !divExt.AuthorizesClaim(), "EvaluateDiversity did not reject external provenance with INVALID_ELIGIBILITY"); err != nil {
		return summaryOutput{}, err
	}

	// CR-COM-001 retention via typed API: conversational purge vs ReputationEvidence preservation
	readAt := int64(1020)
	convRes, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassConversationalMessage,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeAfterSend, TTL: 60},
		SentAt:          1000,
		ReadAt:          &readAt,
		Now:             1061,
		RequestedAction: cr.RetentionActionPurge,
	})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluateRetention conv purge failed: %w", err)
	}
	conversationalPurged := convRes.Status == cr.StatusContinue && convRes.State != nil && *convRes.State == cr.RetentionStatePurged && convRes.Mock && !convRes.AuthorizesClaim()
	if err := require(conversationalPurged, "expected conversational message purge"); err != nil {
		return summaryOutput{}, err
	}

	evEval, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassReputationEvidence,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          1000,
		ReadAt:          nil,
		Now:             5000,
		RequestedAction: cr.RetentionActionEvaluate,
	})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluateRetention evidence eval failed: %w", err)
	}
	evPurge, err := client.EvaluateRetention(cr.RetentionInput{
		RecordClass:     cr.RecordClassReputationEvidence,
		Policy:          cr.ExpiryPolicy{Mode: cr.ExpiryModeNoExpiry},
		SentAt:          1000,
		ReadAt:          nil,
		Now:             5000,
		RequestedAction: cr.RetentionActionPurge,
	})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluateRetention evidence purge failed: %w", err)
	}
	evidencePreserved := evEval.Status == cr.StatusContinue &&
		evEval.State != nil && *evEval.State == cr.RetentionStateRetained &&
		evPurge.Status == cr.StatusInvalid &&
		evPurge.Reason != nil && *evPurge.Reason == cr.CodePolicyMismatch &&
		evPurge.State == nil
	if err := require(evidencePreserved, "ReputationEvidence was not preserved"); err != nil {
		return summaryOutput{}, err
	}

	// Blocked D3/D4 cryptographic operations must fail closed
	_, err = client.VerifyPresentation(policy, cr.PresentationInput{
		Presentation: []byte("opaque-presentation"),
		Challenge:    []byte("nonce"),
		Audience:     "verifier-1",
		Snapshot: cr.SnapshotRef{
			SnapshotID:    "snap-1",
			Epoch:         1,
			PolicyVersion: "v1",
		},
		NowUnixSeconds: 1_700_000_000,
	})
	var vpErr *cr.SDKError
	if err := require(errors.Is(err, cr.ErrCapabilityUnavailable) && errors.As(err, &vpErr) && vpErr.Code == cr.CodeCapabilityUnavailable, "VerifyPresentation must fail closed with CAPABILITY_UNAVAILABLE"); err != nil {
		return summaryOutput{}, err
	}

	_, err = client.ValidateCredential(cr.CredentialInput{
		CredentialBytes: []byte("opaque-credential"),
	})
	var vcErr *cr.SDKError
	if err := require(errors.Is(err, cr.ErrCapabilityUnavailable) && errors.As(err, &vcErr) && vcErr.Code == cr.CodeCapabilityUnavailable, "ValidateCredential must fail closed with CAPABILITY_UNAVAILABLE"); err != nil {
		return summaryOutput{}, err
	}

	return summaryOutput{
		Consumer:                      "go",
		Mode:                          "MOCK",
		AuthorizesClaim:               false,
		VersionGate:                   string(ver.Status),
		PolicyID:                      policy.PolicyID(),
		R0PassStatus:                  string(r0Pass.Status),
		R0PassMock:                    r0Pass.Mock,
		R0PassAuthorizesClaim:         r0Pass.AuthorizesClaim(),
		R0FailReason:                  string(*r0Fail.Reason),
		PolicyBinding:                 string(bindRes.Status),
		Freshness:                     string(freshRes.Status),
		ReplayDetected:                replayDetected,
		LifecycleNextState:            step2.NextState,
		LifecycleDoubleConsumeBlocked: doubleBlocked,
		LifecycleReplayFinalState:     *replayOK.FinalState,
		PipelineStatus:                string(pipeRes.Status),
		DiversityGate:                 string(divPass.Status),
		ConversationalPurged:          conversationalPurged,
		EvidencePreserved:             evidencePreserved,
		D3D4Blocked:                   true,
		VerifyPresentationCode:        string(vpErr.Code),
		ValidateCredentialCode:        string(vcErr.Code),
	}, nil
}

func main() {
	summary, err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-consumer error: %v\n", err)
		os.Exit(1)
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-consumer json error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}
