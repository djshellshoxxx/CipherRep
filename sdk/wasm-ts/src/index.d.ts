/**
 * TypeScript declarations for @cipherrep/sdk-v0 (PROVISIONAL / NONCRYPTOGRAPHIC).
 * Contract source: sdk/contracts/contract.v0.json
 * Target mapping:  sdk/contracts/targets/wasm-typescript.md
 *
 * An operation input object with a member not declared here is malformed input,
 * reported the same way as a wrong field type. Client configuration is exempt.
 */

export const MAX_SAFE_INT: number;
export const MIN_SAFE_INT: number;

export type VerifierStatus =
  | "VALID"
  | "INVALID"
  | "UNSUPPORTED"
  | "STALE"
  | "INDETERMINATE"
  | "CONTINUE";

export type ErrorCategory =
  | "INVALID_INPUT"
  | "UNSUPPORTED"
  | "STALE"
  | "INDETERMINATE"
  | "CONFLICT"
  | "CAPABILITY_UNAVAILABLE";

export type ErrorCode =
  | "INVALID_ENCODING"
  | "INVALID_SIGNATURE"
  | "INVALID_PROOF"
  | "INVALID_ELIGIBILITY"
  | "DUPLICATE_AUTHORIZATION"
  | "AGGREGATE_MISMATCH"
  | "INCOMPLETE_SNAPSHOT"
  | "POLICY_MISMATCH"
  | "AUDIENCE_MISMATCH"
  | "EXPIRED_PRESENTATION"
  | "REVOKED_CREDENTIAL"
  | "UNSUPPORTED_VERSION"
  | "UNSUPPORTED_SUITE"
  | "UNSUPPORTED_CRITICAL_FIELD"
  | "STALE_SNAPSHOT"
  | "TRUST_DATA_UNAVAILABLE"
  | "INVALID_TRANSITION"
  | "NOT_YET_VALID"
  | "REPLAYED_CHALLENGE"
  | "INVALID_INPUT"
  | "CAPABILITY_UNAVAILABLE"
  | "AUTHORIZATION_ALREADY_CONSUMED";

export type LifecycleMachine =
  | "authorization"
  | "contribution"
  | "snapshot"
  | "presentation";

export interface ErrorModelEntry {
  readonly code: ErrorCode;
  readonly category: ErrorCategory;
  readonly verifierStatus: Exclude<VerifierStatus, "VALID" | "CONTINUE"> | null;
  readonly proposed: boolean;
}

export const ERROR_MODEL: readonly ErrorModelEntry[];

export interface ResourceLimits {
  maxInputBytes: number;
  maxListLength: number;
}

export interface ClientConfig {
  supportedMajor: number;
  knownCriticalFields?: string[];
  capabilities: string[];
  limits: ResourceLimits;
}

export interface VersionClaim {
  major: number;
  minor: number;
  criticalFields: string[];
}

export interface VersionDecision {
  accepted: boolean;
  reasonCode: ErrorCode | null;
}

export interface VerificationResult {
  readonly status: VerifierStatus;
  readonly reason: ErrorCode | null;
  readonly policyId: string | null;
  readonly checksPassed: readonly string[];
  readonly mock: boolean;
  readonly authorizesClaim: boolean;
}

export interface PresentedBinding {
  policyId: string;
  domainId: string;
  suiteId: string;
  audienceId: string;
}

export interface FreshnessPresentation {
  issuedAt: number;
  expiresAt: number;
  snapshotTime: number;
  challengeId: string;
}

export interface LifecycleEvent {
  machine: LifecycleMachine;
  currentState: string;
  event: string;
}

export interface LifecycleResult {
  readonly nextState: string;
  readonly idempotentReplay: boolean;
}

export interface LifecycleReplayResult {
  readonly status: VerifierStatus;
  readonly reason: ErrorCode | null;
  /** Null when the replay is INVALID. */
  readonly finalState: string | null;
}

export interface SnapshotRef {
  snapshotId: string;
  epoch: number;
  policyVersion: string;
}

export interface PresentationInput {
  /** Opaque bytes blocked by D3 and D4; never parsed. */
  presentation: Uint8Array;
  challenge: Uint8Array;
  audience: string;
  snapshot: SnapshotRef;
  nowUnixSeconds: number;
}

export interface CredentialInput {
  /** Opaque bytes blocked by D3 and D4; never parsed. */
  credentialBytes: Uint8Array;
}

export type ConformanceProfile =
  | "R0-arithmetic"
  | "P06-version-gate"
  | "P02-policy-binding"
  | "P02-freshness"
  | "P05-lifecycle"
  | "P10-pipeline"
  | "CR-COM-retention"
  | "P11-diversity-confidence"
  | "P13-claim-scope";

export const KNOWN_PROFILES: readonly ConformanceProfile[];

export interface PipelineLifecycleTrace {
  machine: LifecycleMachine;
  events: readonly string[];
}

export interface PipelineInput {
  version: VersionClaim;
  presentedBinding: PresentedBinding;
  presentation: FreshnessPresentation;
  now: number;
  lifecycleTraces?: readonly PipelineLifecycleTrace[];
  ratings: readonly number[];
}

export type RetentionRecordClass = "conversational_message" | "reputation_evidence";
export type RetentionAction = "evaluate" | "purge";
export type RetentionState = "retained" | "expired_purge_eligible" | "purged";

export type RetentionPolicy =
  | { readonly mode: "no_expiry" }
  | { readonly mode: "after_send"; readonly ttl: number }
  | { readonly mode: "after_read"; readonly ttl: number };

export interface RetentionInput {
  recordClass: RetentionRecordClass;
  policy: RetentionPolicy;
  sentAt: number;
  readAt?: number | null;
  now: number;
  requestedAction: RetentionAction;
}

export interface RetentionResult {
  readonly status: VerifierStatus;
  readonly reason: ErrorCode | null;
  readonly state: RetentionState | null;
  readonly mock: boolean;
}

export type Provenance = "native" | "imported" | "legacy" | "external" | "wrapped";

export interface DiversityContribution {
  counterpartyId: string;
  rating: number;
  provenance: Provenance;
}

export interface DiversityPolicy {
  minUniqueCounterparties: number;
  repeatK: number;
  minRepeatCounterparties: number;
  perCounterpartyCap: number;
  minSaturatedDepth: number;
  minTotalRatings: number;
}

export interface DiversityInput {
  contributions: readonly DiversityContribution[];
  policy: DiversityPolicy;
}

/** Candidate integer metrics; not fraud probabilities or proof of non-collusion. */
export interface DiversityResult {
  readonly status: VerifierStatus;
  readonly reason: ErrorCode | null;
  readonly uniqueCounterparties: number;
  readonly repeatCounterparties: number;
  readonly saturatedDepth: number;
  readonly totalRatings: number;
  readonly mock: boolean;
}

export interface ConformanceResult {
  readonly fixtureId: string;
  readonly status: VerifierStatus;
  readonly reason: ErrorCode | null;
  readonly finalState: string | null;
}

export class CipherRepError extends Error {
  readonly code: ErrorCode;
  readonly category: ErrorCategory;
  readonly blockedBy: readonly string[];
  constructor(
    code: ErrorCode,
    category: ErrorCategory,
    message: string,
    blockedBy?: readonly string[]
  );
}

export class ClientHandle {
  readonly supportedMajor: number;
  readonly limits: Readonly<ResourceLimits>;
  readonly capabilities: readonly string[];
  free(): void;
}

export class PolicyHandle {
  readonly policyId: string;
  readonly domainId: string;
  readonly audienceId: string;
  readonly allowedSuites: readonly string[];
  readonly threshold: number;
  readonly minimumCount: number;
  readonly maxSnapshotAge: number;
  free(): void;
}

/** Load the locally built Rust/WASM module explicitly before init. No JS fallback. */
export function loadWasm(options?: {
  /**
   * The WASM bytes (ArrayBuffer or a view), a URL string, or a URL, Request, Response,
   * WebAssembly.Module or a Promise of one of these. The object member covers the types that
   * exist only with the DOM library.
   */
  moduleOrPath?: ArrayBuffer | ArrayBufferView | string | object;
}): Promise<void>;
/** Reports rust-wasm only after successful module instantiation. */
export function wasmBackend(): "rust-wasm" | "unavailable";
export function init(config: ClientConfig): ClientHandle;
export function handleRelease(handle: ClientHandle | PolicyHandle): void;
export function negotiateVersion(
  handle: ClientHandle,
  major: number,
  minor: number,
  criticalFields?: readonly string[]
): VerificationResult;
export function negotiateVersionClaim(
  handle: ClientHandle,
  claim: VersionClaim
): VersionDecision;
export function loadPolicy(
  handle: ClientHandle,
  policyJson: string | Uint8Array
): PolicyHandle;
export function evaluatePolicy(
  handle: ClientHandle,
  policy: PolicyHandle,
  ratings: readonly number[]
): VerificationResult;
export function checkPolicyBinding(
  handle: ClientHandle,
  policy: PolicyHandle,
  presented: PresentedBinding
): VerificationResult;
export function checkFreshness(
  handle: ClientHandle,
  policy: PolicyHandle,
  presentation: FreshnessPresentation,
  now: number,
  seenChallenges?: readonly string[]
): VerificationResult;
export function lifecycleApplyEvent(
  handle: ClientHandle,
  event: LifecycleEvent
): LifecycleResult;
/**
 * Replay events from the machine's initial state (PROVISIONAL).
 * An empty list reports the initial state. A second consume reports
 * DUPLICATE_AUTHORIZATION. snapshot and presentation throw
 * CipherRepError("CAPABILITY_UNAVAILABLE") with blockedBy ["B15"].
 */
export function lifecycleReplay(
  handle: ClientHandle,
  machine: LifecycleMachine,
  events: readonly string[]
): LifecycleReplayResult;
/**
 * Evaluate the full P10 noncryptographic verification pipeline (PROVISIONAL).
 * Always emits CONTINUE (never VALID) when all noncryptographic gates pass.
 * The lifecycle gate checks only that every step is legal. A trace that ends revoked, rejected,
 * superseded or expired passes it (owner item OD-S1 is open). lifecycleReplay reports the end state.
 * The call does not check where the ratings come from. evaluateDiversity answers
 * INVALID_ELIGIBILITY for contributions whose caller-declared label is not native. Labels are
 * declared by the caller, not proven.
 */
export function evaluatePipeline(
  handle: ClientHandle,
  policy: PolicyHandle,
  input: PipelineInput,
  seenChallenges?: readonly string[]
): VerificationResult;
/**
 * Evaluate CR-COM-001 message expiry and evidence retention rules (PROVISIONAL).
 * Never emits VALID; strictly protects reputation_evidence from expiry and purge.
 */
export function evaluateRetention(
  handle: ClientHandle,
  input: RetentionInput
): RetentionResult;
/** PROVISIONAL P11 candidate metrics. Passing is CONTINUE, never VALID. */
export function evaluateDiversity(
  handle: ClientHandle,
  input: DiversityInput
): DiversityResult;
/** BLOCKED by D3 and D4: always throws CipherRepError("CAPABILITY_UNAVAILABLE"). */
export function verifyPresentation(
  handle: ClientHandle,
  policy: PolicyHandle,
  input: PresentationInput
): never;
/** BLOCKED by D3 and D4: always throws CipherRepError("CAPABILITY_UNAVAILABLE"). */
export function validateCredential(
  handle: ClientHandle,
  input: CredentialInput
): never;
export function conformanceRun(
  handle: ClientHandle,
  profile: string,
  fixtureJson: string | Uint8Array
): ConformanceResult;
export function parseStrictIJson(input: string | Uint8Array): unknown;
