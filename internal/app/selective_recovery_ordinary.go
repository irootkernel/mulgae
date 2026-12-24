package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
)

type ordinaryRecoveryFinal struct {
	SchemaVersion string                         `json:"schema_version"`
	SessionID     string                         `json:"session_id"`
	RunID         string                         `json:"run_id"`
	Recovery      json.RawMessage                `json:"recovery_support"`
	Roles         []artifactwire.RoleOutcome     `json:"role_outcomes"`
	Coverage      domain.CoverageStatus          `json:"coverage_status"`
	Content       domain.ContentVerdict          `json:"content_verdict"`
	CI            domain.CIDecision              `json:"ci_decision"`
	Threshold     artifactwire.SeverityThreshold `json:"severity_threshold"`
	Requirements  *artifactwire.ArtifactIdentity `json:"requirements_support"`
	Target        struct {
		Live struct {
			NoChange bool   `json:"no_change"`
			SHA256   string `json:"source_identity_sha256"`
			Identity struct {
				Scope     string `json:"scope"`
				Operand   string `json:"operand"`
				Base      string `json:"base_oid"`
				Head      string `json:"head_oid"`
				EmptyBase bool   `json:"empty_base"`
			} `json:"identity"`
		} `json:"live_source"`
	} `json:"target"`
	Provenance struct {
		Comparison json.RawMessage                       `json:"recovery_source_comparison"`
		Production artifactwire.LiveProductionProvenance `json:"live_production"`
	} `json:"provenance"`
}

type ordinaryRecoveryManifest struct {
	SchemaVersion string                         `json:"schema_version"`
	Recovery      json.RawMessage                `json:"recovery_support"`
	Attempts      []artifactwire.ManifestAttempt `json:"attempts"`
	Requirements  *artifactwire.ArtifactIdentity `json:"requirements_support"`
	Index         struct {
		Support artifactwire.ArtifactIdentity `json:"support_index"`
	} `json:"composite_identity"`
}

// ValidateOrdinaryRecovery checks support in the immutable publication context.
// read resolves only canonical, run-qualified support paths from the same view.
// The caller has already verified the final/manifest authority and schemas.
func ValidateOrdinaryRecovery(ctx context.Context, validator validation.SchemaValidator, run ports.PublicationRun, finalBytes, manifestBytes, indexBytes []byte, read func(string) ([]byte, error)) (*artifactwire.SelectiveRecovery, error) {
	var final ordinaryRecoveryFinal
	var manifest ordinaryRecoveryManifest
	var index artifactwire.SupportIndex
	if err := json.Unmarshal(finalBytes, &final); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, err
	}
	if err := strictjson.DecodeObject(indexBytes, &index); err != nil {
		return nil, err
	}
	prefix := artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), "")
	recoveryPath := prefix + artifactwire.SelectiveRecoveryPath
	v6 := final.SchemaVersion == artifactwire.ReviewArtifactV6 && artifactwire.CurrentRecoveryManifest(manifest.SchemaVersion)
	identities := make(map[string]string, len(index.Artifacts))
	for _, item := range index.Artifacts {
		path, err := ports.NewSafeRelativePath(item.Path)
		if err != nil || !validRecoveryDigest(item.SHA256) || identities[item.Path] != "" {
			return nil, fmt.Errorf("invalid recovery support index member")
		}
		kind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), path)
		if err != nil || kind == ports.RunSupportArtifactSupportIndex {
			return nil, fmt.Errorf("invalid indexed recovery support path")
		}
		identities[item.Path] = item.SHA256
	}
	recoveryDigest := identities[recoveryPath]
	if !v6 {
		if index.SchemaVersion == artifactwire.SupportIndexV5 || recoveryDigest != "" || len(final.Recovery) != 0 || len(manifest.Recovery) != 0 {
			return nil, fmt.Errorf("legacy record declares ordinary recovery support")
		}
		return nil, nil
	}
	if index.SchemaVersion != artifactwire.SupportIndexV5 || manifest.Index.Support.Path != prefix+artifactwire.SupportIndexPath ||
		manifest.Index.Support.SHA256 != RecoveryDigest(indexBytes) || !bytes.Equal(final.Recovery, manifest.Recovery) || len(final.Recovery) == 0 {
		return nil, fmt.Errorf("invalid ordinary recovery descriptors")
	}
	readBound := func(path string) ([]byte, error) {
		name := prefix + path
		if identities[name] == "" {
			return nil, fmt.Errorf("required ordinary support is not indexed")
		}
		raw, err := read(name)
		if err != nil {
			return nil, err
		}
		if RecoveryDigest(raw) != identities[name] {
			return nil, fmt.Errorf("ordinary support bytes differ from the index")
		}
		return raw, nil
	}
	if err := matchOrdinaryRequirements(ctx, validator, final, manifest, prefix, identities, readBound); err != nil {
		return nil, err
	}
	if final.Target.Live.NoChange {
		if string(final.Recovery) != "null" || string(final.Provenance.Comparison) != "null" || recoveryDigest != "" {
			return nil, fmt.Errorf("no-change record contains recovery metadata")
		}
		return nil, nil
	}
	if string(final.Recovery) == "null" {
		if string(final.Provenance.Comparison) != "null" || recoveryDigest != "" {
			return nil, fmt.Errorf("invalid ordinary recovery descriptors")
		}
		return nil, nil
	}
	var pointer artifactwire.ArtifactIdentity
	if err := strictjson.DecodeObject(final.Recovery, &pointer); err != nil || pointer.Path != artifactwire.SelectiveRecoveryPath || pointer.SHA256 != recoveryDigest || !validRecoveryDigest(recoveryDigest) {
		return nil, fmt.Errorf("invalid ordinary recovery support pointer")
	}
	data, err := readBound(artifactwire.SelectiveRecoveryPath)
	if err != nil {
		return nil, fmt.Errorf("ordinary recovery support is missing or changed: %w", err)
	}
	doc, err := DecodeSelectiveRecovery(data)
	if err != nil {
		return nil, err
	}
	if err := matchOrdinaryRecovery(final, manifest, doc); err != nil {
		return nil, err
	}
	if (doc.Inputs.Requirements != nil) != (final.Requirements != nil) || doc.Inputs.Requirements != nil &&
		(doc.Inputs.Requirements.Path != validation.RequirementsInputPath || doc.Inputs.Requirements.SHA256 != identities[prefix+validation.RequirementsInputPath]) {
		return nil, fmt.Errorf("recovery requirements authority differs")
	}
	if err := matchOrdinaryInvocations(manifest.Attempts, doc.Execution.Invocations, readBound); err != nil {
		return nil, err
	}
	return &doc, nil
}

func matchOrdinaryRequirements(ctx context.Context, validator validation.SchemaValidator, final ordinaryRecoveryFinal, manifest ordinaryRecoveryManifest, prefix string, identities map[string]string, read func(string) ([]byte, error)) error {
	if !equalOptional(final.Requirements, manifest.Requirements) {
		return fmt.Errorf("requirements final and manifest bindings differ")
	}
	expected := make(map[string]bool)
	if binding := final.Requirements; binding != nil {
		if binding.Path != validation.RequirementsSupportPath || binding.SHA256 != identities[prefix+binding.Path] {
			return fmt.Errorf("requirements support is not bound to the index")
		}
		metadata, err := read(binding.Path)
		if err != nil {
			return err
		}
		input, err := read(validation.RequirementsInputPath)
		if err != nil {
			return err
		}
		roles := make([]domain.Role, len(final.Roles))
		for i, role := range final.Roles {
			roles[i] = domain.Role(role.Role)
		}
		admitted, err := validation.DecodeRequirementsInput(input, roles)
		if err != nil {
			return err
		}
		_, refs, err := validation.DecodeRequirementsSupport(ctx, validator, metadata, input, admitted.Requirements(), final.Target.Live.NoChange)
		if err != nil {
			return err
		}
		expected[prefix+binding.Path], expected[prefix+validation.RequirementsInputPath] = true, true
		for _, ref := range refs {
			path := prefix + ref.Path()
			if identities[path] != ref.SHA256() {
				return fmt.Errorf("requirements content is not bound to the index")
			}
			expected[path] = true
		}
	}
	for name := range identities {
		if strings.HasPrefix(name, prefix+"requirements/") && !expected[name] {
			return fmt.Errorf("unbound ordinary requirements support")
		}
	}
	return nil
}

func matchOrdinaryRecovery(final ordinaryRecoveryFinal, manifest ordinaryRecoveryManifest, doc artifactwire.SelectiveRecovery) error {
	var summary artifactwire.RecoverySourceSummary
	if err := strictjson.DecodeObject(final.Provenance.Comparison, &summary); err != nil || summary.Basis != doc.Source.Basis ||
		!equalOptional(summary.WorkspaceChangeCount, doc.Source.Count) {
		return fmt.Errorf("ordinary recovery observation summary differs")
	}
	observation, err := DecodeRecoverySource(doc.Source)
	if err != nil {
		return err
	}
	live := final.Target.Live
	expectedBase, expectedHead := observation.Base().String(), observation.Head().String()
	if observation.Selector().Scope() == domain.LiveSourceStage {
		expectedBase, expectedHead = expectedHead, ""
	}
	production := final.Provenance.Production
	binding := ""
	if doc.ProjectBinding != nil {
		binding = *doc.ProjectBinding
	}
	expectedReceipt := "source-terminal:v1:" + RecoveryDigest([]byte("mulgae-source-terminal/v1\x00"+doc.SessionID+"\x00"+doc.RunID+"\x00"+binding+"\x00"+doc.SourceIdentitySHA256))
	if doc.RunID != final.RunID || doc.SessionID != final.SessionID || doc.SourceIdentitySHA256 != live.SHA256 ||
		production.SourceIdentitySHA256 != live.SHA256 || production.SourceTerminalReceipt != expectedReceipt ||
		doc.Source.Scope != live.Identity.Scope || doc.Source.Operand != live.Identity.Operand ||
		expectedBase != live.Identity.Base || expectedHead != live.Identity.Head || observation.EmptyBase() != live.Identity.EmptyBase ||
		production.ObjectivePresent != (doc.Inputs.ObjectiveSHA256 != nil) || !equalOptional(doc.Inputs.ObjectiveSHA256, production.ObjectiveSHA256) {
		return fmt.Errorf("ordinary recovery input or source differs")
	}
	if len(doc.Policy.Roster) != len(final.Roles) || final.Threshold.RequestChangesAtOrAbove != doc.Policy.CI.Threshold {
		return fmt.Errorf("ordinary recovery policy differs")
	}
	policy := doc.Policy.CI
	fail := final.Content == domain.ContentRequestChanges && policy.RequestChangesFails ||
		final.Coverage == domain.CoverageIncomplete && policy.IncompleteReviewFails ||
		final.Coverage == domain.CoverageDegraded && policy.DegradedReviewFails
	if fail != (final.CI == domain.CIFail) {
		return fmt.Errorf("ordinary recovery CI policy differs")
	}
	executed := make(map[string]string, len(doc.Execution.Roles))
	for _, row := range doc.Execution.Roles {
		executed[row.Role] = row.ProviderInstance
	}
	for i, row := range doc.Policy.Roster {
		role := final.Roles[i]
		if row.Role != role.Role || row.Required != role.Required ||
			role.ProviderInstance != nil && *role.ProviderInstance != row.Route.Instance ||
			role.QualificationFailure != nil && (role.QualificationFailure.ProviderFamily != row.Route.Family || executed[role.Role] != "") {
			return fmt.Errorf("ordinary recovery role identity differs")
		}
	}
	for _, attempt := range manifest.Attempts {
		if executed[attempt.Role] != attempt.ProviderInstance {
			return fmt.Errorf("ordinary recovery attempt route differs")
		}
	}
	return nil
}

func matchOrdinaryInvocations(attempts []artifactwire.ManifestAttempt, observations []artifactwire.RecoveryInvocation, read func(string) ([]byte, error)) error {
	type invocationKey struct {
		attempt  string
		sequence uint64
	}
	byInvocation := make(map[invocationKey]artifactwire.RecoveryInvocation, len(observations))
	for _, observation := range observations {
		key := invocationKey{observation.AttemptID, observation.Sequence}
		if _, exists := byInvocation[key]; exists {
			return fmt.Errorf("duplicate ordinary recovery invocation sequence")
		}
		byInvocation[key] = observation
	}
	for _, attempt := range attempts {
		path := artifactwire.AttemptPath(attempt.AttemptID, "status.json")
		if attempt.Path != path || attempt.InvocationCount < 1 {
			return fmt.Errorf("ordinary recovery attempt status is not canonical")
		}
		raw, err := read(path)
		if err != nil {
			return err
		}
		var status artifactwire.AttemptStatus
		if err := strictjson.DecodeObject(raw, &status); err != nil || status.SchemaVersion != "mulgae-attempt-status.v1" ||
			status.AttemptID != attempt.AttemptID || len(status.Invocations) != attempt.InvocationCount {
			return fmt.Errorf("ordinary recovery attempt status differs from manifest")
		}
		for i, invocation := range status.Invocations {
			key := invocationKey{attempt.AttemptID, invocation.Sequence}
			observation, ok := byInvocation[key]
			if invocation.Sequence != uint64(i+1) || !domain.InvocationPurpose(invocation.Purpose).Valid() ||
				!ok || observation.Role != attempt.Role || observation.Purpose != invocation.Purpose {
				return fmt.Errorf("ordinary recovery invocation differs from attempt status")
			}
			delete(byInvocation, key)
		}
	}
	if len(byInvocation) != 0 {
		return fmt.Errorf("ordinary recovery invocation lacks a recorded execution")
	}
	return nil
}

func equalOptional[T comparable](left, right *T) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}
