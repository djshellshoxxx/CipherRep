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
	PipelineStatus                string `json:"pipeline_status"`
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
	ratings := make([]int64, 20)
	for i := range ratings {
		ratings[i] = 90
	}
	r0Pass, err := client.EvaluatePolicy(policy, ratings)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluatePolicy pass failed: %w", err)
	}
	if err := require(r0Pass.Status == cr.StatusValid && r0Pass.Mock && !r0Pass.AuthorizesClaim(), "expected MOCK R0 pass"); err != nil {
		return summaryOutput{}, err
	}

	ratings[19] = 89
	r0Fail, err := client.EvaluatePolicy(policy, ratings)
	if err != nil {
		return summaryOutput{}, fmt.Errorf("EvaluatePolicy fail failed: %w", err)
	}
	if err := require(r0Fail.Status == cr.StatusInvalid && r0Fail.Reason != nil && *r0Fail.Reason == cr.CodePolicyMismatch && r0Fail.Mock, "expected MOCK R0 fail with POLICY_MISMATCH"); err != nil {
		return summaryOutput{}, err
	}

	// Policy binding
	bindRes, err := client.CheckPolicyBinding(policy, cr.PresentedBinding{
		PolicyID:   "market-trade-v1",
		DomainID:   "marketplace.trade",
		SuiteID:    "suite-a",
		AudienceID: "verifier-1",
	})
	if err != nil {
		return summaryOutput{}, fmt.Errorf("CheckPolicyBinding failed: %w", err)
	}
	if err := require(bindRes.Status == cr.StatusContinue && !bindRes.AuthorizesClaim(), "policy binding failed"); err != nil {
		return summaryOutput{}, err
	}

	// Freshness + replay detection
	freshRes, err := client.CheckFreshness(policy, cr.FreshnessPresentation{
		IssuedAt:     1000,
		ExpiresAt:    2000,
		SnapshotTime: 1450,
		ChallengeID:  "c-new",
	}, 1500, []string{"c-old"})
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

	// Noncryptographic P10-pipeline conformance check (CONTINUE, never VALID)
	const pipeFixture = `{
		"fixture_version": "0.2",
		"fixture_id": "ext-go-pipeline",
		"profile": "P10-pipeline",
		"input": {
			"version": {"local": {"major": 1, "known_critical": ["policy-id"]}, "message": {"major": 1, "minor": 0, "critical": ["policy-id"]}},
			"policy": {
				"verifier": {"policy_id": "market-trade-v1", "domain_id": "marketplace.trade", "allowed_suites": ["suite-a"], "audience_id": "verifier-1"},
				"presentation": {"policy_id": "market-trade-v1", "domain_id": "marketplace.trade", "suite_id": "suite-a", "audience_id": "verifier-1"}
			},
			"freshness": {
				"now": 1500,
				"verifier": {"max_snapshot_age": 100, "seen_challenges": ["c-old"]},
				"presentation": {"issued_at": 1000, "expires_at": 2000, "snapshot_time": 1450, "challenge_id": "c-new"}
			},
			"lifecycle": [{"machine": "authorization", "events": ["issued", "consumed"]}],
			"arithmetic": {"ratings": [95, 90, 85], "threshold": 90, "minimum_count": 3}
		}
	}`
	pipeRes, err := client.ConformanceRun("P10-pipeline", []byte(pipeFixture))
	if err != nil {
		return summaryOutput{}, fmt.Errorf("ConformanceRun pipeline failed: %w", err)
	}
	if err := require(pipeRes.Status == cr.StatusContinue && pipeRes.Reason == nil, "pipeline must emit CONTINUE, never VALID"); err != nil {
		return summaryOutput{}, err
	}

	// CR-COM-retention conformance checks: conversational purge vs ReputationEvidence preservation
	const convPurgeFixture = `{
		"fixture_version": "0.2",
		"fixture_id": "ext-go-conv-purge",
		"profile": "CR-COM-retention",
		"input": {
			"record_class": "conversational_message",
			"policy": {"mode": "after_send", "ttl": 60},
			"sent_at": 1000,
			"read_at": 1020,
			"now": 1061,
			"requested_action": "purge"
		}
	}`
	convRes, err := client.ConformanceRun("CR-COM-retention", []byte(convPurgeFixture))
	if err != nil {
		return summaryOutput{}, fmt.Errorf("ConformanceRun conv purge failed: %w", err)
	}
	conversationalPurged := convRes.Status == cr.StatusContinue && convRes.FinalState != nil && *convRes.FinalState == "purged"
	if err := require(conversationalPurged, "expected conversational message purge"); err != nil {
		return summaryOutput{}, err
	}

	const evEvalFixture = `{
		"fixture_version": "0.2",
		"fixture_id": "ext-go-ev-eval",
		"profile": "CR-COM-retention",
		"input": {
			"record_class": "reputation_evidence",
			"policy": {"mode": "no_expiry"},
			"sent_at": 1000,
			"read_at": null,
			"now": 5000,
			"requested_action": "evaluate"
		}
	}`
	const evPurgeFixture = `{
		"fixture_version": "0.2",
		"fixture_id": "ext-go-ev-purge",
		"profile": "CR-COM-retention",
		"input": {
			"record_class": "reputation_evidence",
			"policy": {"mode": "no_expiry"},
			"sent_at": 1000,
			"read_at": null,
			"now": 5000,
			"requested_action": "purge"
		}
	}`
	evEval, err := client.ConformanceRun("CR-COM-retention", []byte(evEvalFixture))
	if err != nil {
		return summaryOutput{}, fmt.Errorf("ConformanceRun evidence eval failed: %w", err)
	}
	evPurge, err := client.ConformanceRun("CR-COM-retention", []byte(evPurgeFixture))
	if err != nil {
		return summaryOutput{}, fmt.Errorf("ConformanceRun evidence purge failed: %w", err)
	}
	evidencePreserved := evEval.Status == cr.StatusContinue &&
		evEval.FinalState != nil && *evEval.FinalState == "retained" &&
		evPurge.Status == cr.StatusInvalid &&
		evPurge.Reason != nil && *evPurge.Reason == cr.CodePolicyMismatch &&
		evPurge.FinalState == nil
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
		PipelineStatus:                string(pipeRes.Status),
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
