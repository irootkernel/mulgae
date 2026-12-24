package livefixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	DefaultSessionID = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	DefaultRunID     = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	DefaultReviewID  = "019f596a-d174-7321-b920-c2d312c82cc2"
)

// RunInfo describes one materialized live P2 committed run.
type RunInfo struct {
	SessionID            string
	RunID                string
	ReviewID             string
	SourceIdentitySHA256 string
	FinalPath            string
	FinalSHA256          string
	ManifestPath         string
	ManifestSHA256       string
	SupportIndexPath     string
	Epoch                uint64
}

type config struct {
	sessionID    string
	runID        string
	reviewID     string
	parentRunID  string
	state        string
	completedAt  string
	epoch        uint64
	findingCount int
	noChange     bool
}

// Option customizes MaterializeOrdinary.
type Option func(*config)

// WithIDs overrides the session, run, and review IDs.
func WithIDs(sessionID, runID, reviewID string) Option {
	return func(c *config) {
		c.sessionID = sessionID
		c.runID = runID
		c.reviewID = reviewID
	}
}

// WithEpoch overrides the store epoch number (default 1).
func WithEpoch(epoch uint64) Option {
	return func(c *config) {
		c.epoch = epoch
	}
}

// WithFindingCount overrides the number of committed findings (default 1).
func WithFindingCount(count int) Option {
	return func(c *config) {
		c.findingCount = count
	}
}

// WithNoChange materializes a provider-free live no-change committed run.
func WithNoChange() Option {
	return func(c *config) {
		c.noChange = true
		c.findingCount = 0
	}
}

// WithParentRunID sets parent_run_id in the lineage edge, final, and manifest.
func WithParentRunID(parent string) Option {
	return func(c *config) {
		c.parentRunID = parent
	}
}

// WithState overrides state and completed_at timestamps on the manifest.
func WithState(state, completedAt string) Option {
	return func(c *config) {
		c.state = state
		c.completedAt = completedAt
	}
}

// MustMaterializeOrdinary writes a committed live ReviewArtifactV6 + RunManifestV7
// run beneath artifactsDir (e.g. "<project>/.mulgae").
func MustMaterializeOrdinary(t testing.TB, artifactsDir string, opts ...Option) RunInfo {
	t.Helper()
	info, err := MaterializeOrdinary(artifactsDir, opts...)
	if err != nil {
		t.Fatalf("livefixture.MaterializeOrdinary: %v", err)
	}
	return info
}

// MaterializeOrdinary writes a committed live ReviewArtifactV6 + RunManifestV7
// run beneath artifactsDir.
func MaterializeOrdinary(artifactsDir string, opts ...Option) (RunInfo, error) {
	cfg := config{
		sessionID:    DefaultSessionID,
		runID:        DefaultRunID,
		reviewID:     DefaultReviewID,
		state:        "completed",
		completedAt:  "2026-07-13T03:01:00Z",
		epoch:        1,
		findingCount: 1,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.epoch == 0 {
		return RunInfo{}, fmt.Errorf("epoch must be positive")
	}

	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		return RunInfo{}, err
	}
	var changes []ports.LiveSourceChange
	var metaChanges []evidence.LiveSourceChange
	if !cfg.noChange {
		count := max(1, cfg.findingCount)
		for i := 0; i < count; i++ {
			relPath := "internal/example.go"
			if count > 1 {
				relPath = fmt.Sprintf("internal/example-%d.go", i+1)
			}
			safePath, err := ports.NewSafeRelativePath(relPath)
			if err != nil {
				return RunInfo{}, err
			}
			changes = append(changes, ports.LiveSourceChange{Kind: "included", After: safePath})
			metaChanges = append(metaChanges, evidence.LiveSourceChange{Kind: "included", After: relPath})
		}
	} else {
		metaChanges = []evidence.LiveSourceChange{}
	}
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, changes)
	if err != nil {
		return RunInfo{}, err
	}
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		return RunInfo{}, err
	}

	prefix := cfg.sessionID + "/" + cfg.runID
	edgePath := artifactwire.LineageEdgePath(cfg.reviewID)
	finalPath := artifactwire.FinalPath(cfg.sessionID, cfg.runID, cfg.reviewID)
	manifestPath := artifactwire.RunPath(cfg.sessionID, cfg.runID, artifactwire.ManifestPath)
	epochPath := artifactwire.EpochPath(cfg.epoch)
	supportPath := prefix + "/" + artifactwire.SupportIndexPath
	sourcePath := prefix + "/source/source.json"

	files := map[string][]byte{
		sourcePath: identity.Bytes(),
	}

	var parentPtr *string
	if cfg.parentRunID != "" {
		p := cfg.parentRunID
		parentPtr = &p
	}
	edgeDoc := artifactwire.LineageEdge{
		SchemaVersion: artifactwire.LineageEdgeV1,
		EdgeID:        "e_" + cfg.reviewID,
		Child: artifactwire.LineageChild{
			SessionID: cfg.sessionID,
			RunID:     cfg.runID,
			ReviewID:  cfg.reviewID,
		},
		ParentRunID: parentPtr,
	}
	edgeBytes, err := json.Marshal(edgeDoc)
	if err != nil {
		return RunInfo{}, err
	}
	edgeSHA := digest(edgeBytes)

	const (
		buildVersion = "0.1.0"
		buildCommit  = "0123456789abcdef0123456789abcdef01234567"
		attemptLogic = "a_019f596a-d048-79e7-b2b7-59822f012273"
		attemptSec   = "a_019f596a-d0ac-7c12-8b68-0bd73e911b2e"
	)

	var (
		roleOutcomes []map[string]any
		findings     []map[string]any
		providers    []map[string]any
		attempts     []map[string]any
		roleReports  []map[string]any
		verdict      = string(domain.ContentNoFindings)
		ciDecision   = string(domain.CIPass)
		ciReasons    = []string{"policy_evaluated"}
		exitCode     = int(domain.ExitCommittedPass)
	)

	if cfg.noChange {
		switch cfg.state {
		case "degraded":
			exitCode = 4
		case "failed":
			exitCode = 1
		}
		for _, role := range []string{"logic", "security"} {
			roleOutcomes = append(roleOutcomes, map[string]any{
				"role":              role,
				"required":          true,
				"outcome":           "not_applicable",
				"attempt_id":        nil,
				"provider_instance": nil,
				"selected_via":      nil,
				"valid_finding_ids": []string{},
				"failure_reason":    nil,
				"limitations":       []string{evidence.LiveNoChangeLimitation},
			})
		}
		findings = []map[string]any{}
		providers = []map[string]any{}
		attempts = []map[string]any{}
		roleReports = []map[string]any{}
	} else {
		logicReport := []byte("# logic\n\nreport\n")
		secReport := []byte("# security\n\nreport\n")
		logicReportPath := prefix + "/role-reports/logic.md"
		secReportPath := prefix + "/role-reports/security.md"
		files[logicReportPath] = logicReport
		files[secReportPath] = secReport

		validIDs := make([]string, 0, cfg.findingCount)
		findings = make([]map[string]any, 0, cfg.findingCount)
		for i := 0; i < cfg.findingCount; i++ {
			fID := fmt.Sprintf("F%03d", i+1)
			relPath := metaChanges[i].After
			quote := "line one\nline two"
			claim, err := evidence.NewLiveClaim(identity, evidence.SideWorktree, relPath, 1, 2, quote)
			if err != nil {
				return RunInfo{}, err
			}
			excerptSHA, err := claim.ExcerptSHA256([]byte(quote))
			if err != nil {
				return RunInfo{}, err
			}
			finding := map[string]any{
				"id":                fID,
				"fingerprint":       digest([]byte(fID)),
				"role":              "logic",
				"provider_instance": "zcode-logic",
				"severity":          "high",
				"title":             "Finding " + fID,
				"description":       "Verified finding description for " + fID,
				"evidence": []map[string]any{{
					"source": map[string]any{
						"session_id":             cfg.sessionID,
						"run_id":                 cfg.runID,
						"review_id":              cfg.reviewID,
						"finding_id":             fID,
						"source_identity_sha256": identity.SHA256(),
						"source_excerpt_sha256":  excerptSHA,
					},
					"current": map[string]any{
						"source_identity_sha256": identity.SHA256(),
						"side":                   "worktree",
						"path":                   relPath,
						"line_start":             1,
						"line_end":               2,
						"quote":                  quote,
						"current_excerpt_sha256": excerptSHA,
						"verification":           "verified",
					},
				}},
				"recommendation": "Fix " + fID,
				"confidence":     "high",
				"lifecycle":      "open",
			}
			findingJSON, err := json.Marshal(finding)
			if err != nil {
				return RunInfo{}, err
			}
			files[fmt.Sprintf("%s/excerpts/%s_1.md", prefix, fID)] = []byte(quote)
			files[fmt.Sprintf("%s/excerpts/%s.json", prefix, fID)] = findingJSON
			findings = append(findings, finding)
			validIDs = append(validIDs, fID)
		}
		if cfg.findingCount > 0 {
			verdict = string(domain.ContentRequestChanges)
			ciDecision = string(domain.CIFail)
			ciReasons = []string{"request_changes_threshold"}
			exitCode = int(domain.ExitCommittedCIRejected)
		}
		roleOutcomes = []map[string]any{
			{
				"role":              "logic",
				"required":          true,
				"outcome":           "completed",
				"attempt_id":        attemptLogic,
				"provider_instance": "zcode-logic",
				"selected_via":      "primary",
				"valid_finding_ids": validIDs,
				"failure_reason":    nil,
				"limitations":       []string{},
			},
			{
				"role":              "security",
				"required":          true,
				"outcome":           "completed",
				"attempt_id":        attemptSec,
				"provider_instance": "zcode-security",
				"selected_via":      "primary",
				"valid_finding_ids": []string{},
				"failure_reason":    nil,
				"limitations":       []string{},
			},
		}
		nsReceipt := "provider-namespace-terminal:v1:sha256:" + strings.Repeat("a", 64)
		providers = []map[string]any{
			{
				"family":                       "zcode",
				"instance":                     "zcode-logic",
				"version":                      "0.16.5",
				"executable":                   "/opt/mulgae-fixture/herdr-zcode",
				"executable_sha256":            "sha256:" + strings.Repeat("c", 64),
				"launcher":                     "",
				"launcher_sha256":              "",
				"profile_generation":           "fixture",
				"adapter_profile":              "zcode",
				"qualification_receipt_ids":    []string{nsReceipt},
				"packet_transport_receipt_ids": []string{nsReceipt},
				"namespace_terminal_receipt":   nsReceipt,
			},
			{
				"family":                       "zcode",
				"instance":                     "zcode-security",
				"version":                      "0.16.5",
				"executable":                   "/opt/mulgae-fixture/herdr-zcode",
				"executable_sha256":            "sha256:" + strings.Repeat("d", 64),
				"launcher":                     "",
				"launcher_sha256":              "",
				"profile_generation":           "fixture",
				"adapter_profile":              "zcode",
				"qualification_receipt_ids":    []string{nsReceipt},
				"packet_transport_receipt_ids": []string{nsReceipt},
				"namespace_terminal_receipt":   nsReceipt,
			},
		}
		attempts = []map[string]any{
			{"attempt_id": attemptLogic, "role": "logic", "provider_instance": "zcode-logic", "selected_as": "primary", "state": "succeeded", "parse_state": "valid", "validation_state": "valid", "path": "attempts/" + attemptLogic + "/status.json", "invocation_count": 1},
			{"attempt_id": attemptSec, "role": "security", "provider_instance": "zcode-security", "selected_as": "primary", "state": "succeeded", "parse_state": "valid", "validation_state": "valid", "path": "attempts/" + attemptSec + "/status.json", "invocation_count": 1},
		}
		roleReports = []map[string]any{
			{"role": "logic", "path": "role-reports/logic.md", "sha256": digest(logicReport), "byte_length": len(logicReport), "provider_instance": "zcode-logic", "attempt_id": attemptLogic, "content_type": "text/markdown", "transport": "stdout"},
			{"role": "security", "path": "role-reports/security.md", "sha256": digest(secReport), "byte_length": len(secReport), "provider_instance": "zcode-security", "attempt_id": attemptSec, "content_type": "text/markdown", "transport": "stdout"},
		}
	}

	support := artifactwire.SupportIndex{SchemaVersion: artifactwire.SupportIndexV5, Artifacts: make([]artifactwire.ArtifactIdentity, 0, len(files))}
	for p, b := range files {
		support.Artifacts = append(support.Artifacts, artifactwire.ArtifactIdentity{Path: p, SHA256: digest(b)})
	}
	sort.Slice(support.Artifacts, func(i, j int) bool { return support.Artifacts[i].Path < support.Artifacts[j].Path })
	supportBytes, err := json.Marshal(support)
	if err != nil {
		return RunInfo{}, err
	}
	supportSHA := digest(supportBytes)
	files[supportPath] = supportBytes

	lineageRef := map[string]any{
		"parent_run_id":       parentPtr,
		"source_run_id":       nil,
		"source_review_id":    nil,
		"source_finding_ref":  nil,
		"replay_mode":         nil,
		"lineage_edge_path":   edgePath,
		"lineage_edge_sha256": edgeSHA,
	}

	finalDoc := map[string]any{
		"schema_version":    artifactwire.ReviewArtifactV6,
		"session_id":        cfg.sessionID,
		"run_id":            cfg.runID,
		"review_id":         cfg.reviewID,
		"run_type":          "review",
		"created_at":        "2026-07-13T03:00:00Z",
		"mulgae":            map[string]any{"version": buildVersion, "commit": buildCommit},
		"immutable_lineage": lineageRef,
		"target": map[string]any{
			"manifest_path": "source/source.json",
			"base_oid":      nil,
			"head_oid":      nil,
			"live_source": map[string]any{
				"identity":               json.RawMessage(identity.Bytes()),
				"source_identity_sha256": identity.SHA256(),
				"changes":                metaChanges,
				"no_change":              cfg.noChange,
				"consistency":            "caller_maintained",
				"replay_availability":    "unsupported",
				"binary_evidence":        []any{},
			},
		},
		"validation": map[string]any{
			"status":              "valid",
			"schema_validation":   "passed",
			"semantic_validation": "passed",
			"evidence_validation": "passed",
		},
		"content_verdict":              verdict,
		"coverage_status":              "complete",
		"structured_extraction_status": "structured",
		"publication_status":           "committed",
		"ci_decision":                  ciDecision,
		"ci_reason_codes":              ciReasons,
		"severity_threshold": map[string]any{
			"request_changes_at_or_above": "high",
			"policy_source":               "project_local",
		},
		"role_outcomes":        roleOutcomes,
		"findings":             findings,
		"limitations":          []string{},
		"recovery_support":     nil,
		"requirements_support": nil,
		"provenance": map[string]any{
			"aggregation_path":           "aggregation.json",
			"final_validation_path":      "validation/final.json",
			"manifest_path":              "manifest.json",
			"recovery_source_comparison": nil,
			"live_production": map[string]any{
				"build_product":           "mulgae",
				"build_version":           buildVersion,
				"build_commit":            buildCommit,
				"objective_sha256":        nil,
				"objective_present":       false,
				"source_identity_sha256":  identity.SHA256(),
				"source_terminal_receipt": "source-terminal:v1:sha256:" + strings.Repeat("b", 64),
				"providers":               providers,
			},
		},
	}
	finalBytes, err := json.Marshal(finalDoc)
	if err != nil {
		return RunInfo{}, err
	}
	finalSHA := digest(finalBytes)

	manifestDoc := map[string]any{
		"schema_version":               artifactwire.RunManifestV7,
		"session_id":                   cfg.sessionID,
		"run_id":                       cfg.runID,
		"run_type":                     "review",
		"state":                        cfg.state,
		"sealed":                       true,
		"created_at":                   "2026-07-13T03:00:00Z",
		"started_at":                   "2026-07-13T03:00:00Z",
		"completed_at":                 cfg.completedAt,
		"mulgae_version":               buildVersion,
		"context_refs":                 []string{},
		"immutable_lineage":            lineageRef,
		"target":                       map[string]any{"manifest_path": "source/source.json", "source_identity_sha256": identity.SHA256()},
		"selected_roles":               []string{"logic", "security"},
		"required_roles":               []string{"logic", "security"},
		"qualification_blocks":         []any{},
		"attempts":                     attempts,
		"content_verdict":              verdict,
		"coverage_status":              "complete",
		"structured_extraction_status": "structured",
		"publication_status":           "committed",
		"ci_decision":                  ciDecision,
		"ci_reason_codes":              ciReasons,
		"persisted_journal_state":      "completed",
		"durable_observation_class":    "P2_COMMITTED",
		"derived_publication_status":   "committed",
		"publication_authority":        "P2",
		"recovery_journal": map[string]any{
			"expected_staged":            nil,
			"expected_final":             map[string]any{"path": finalPath, "sha256": finalSHA},
			"validated_candidate_sha256": finalSHA,
		},
		"composite_identity": map[string]any{
			"manifest":      map[string]any{"path": manifestPath},
			"lineage_edge":  map[string]any{"path": edgePath, "sha256": edgeSHA},
			"epoch":         map[string]any{"path": epochPath},
			"support_index": map[string]any{"path": supportPath, "sha256": supportSHA},
		},
		"recovery_action":      "reconstruct_completed_status",
		"final_review":         map[string]any{"review_id": cfg.reviewID, "path": finalPath, "sha256": finalSHA},
		"role_reports":         roleReports,
		"recovery_support":     nil,
		"requirements_support": nil,
		"failures":             []any{},
		"warnings":             []string{},
		"exit_code":            exitCode,
	}
	manifestBytes, err := json.Marshal(manifestDoc)
	if err != nil {
		return RunInfo{}, err
	}
	manifestSHA := digest(manifestBytes)

	files[finalPath] = finalBytes
	files[manifestPath] = manifestBytes

	epochCounterPath := filepath.Join(artifactsDir, "store", "epoch")
	counterEpoch := cfg.epoch
	if existingRaw, readErr := os.ReadFile(epochCounterPath); readErr == nil {
		if parsed, parseErr := strconv.ParseUint(strings.TrimSpace(string(existingRaw)), 10, 64); parseErr == nil && parsed > counterEpoch {
			counterEpoch = parsed
		}
	}
	files["store/epoch"] = []byte(strconv.FormatUint(counterEpoch, 10) + "\n")

	for rel, raw := range files {
		dst := filepath.Join(artifactsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return RunInfo{}, err
		}
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			return RunInfo{}, err
		}
	}

	return RunInfo{
		SessionID:            cfg.sessionID,
		RunID:                cfg.runID,
		ReviewID:             cfg.reviewID,
		SourceIdentitySHA256: identity.SHA256(),
		FinalPath:            finalPath,
		FinalSHA256:          finalSHA,
		ManifestPath:         manifestPath,
		ManifestSHA256:       manifestSHA,
		SupportIndexPath:     supportPath,
		Epoch:                cfg.epoch,
	}, nil
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
