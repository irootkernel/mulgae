package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
)

// LiveCompositeParentMaterial is the inspected parent projection supplied to
// publication. Support contains verified result copies and origin receipts.
type LiveCompositeParentMaterial struct {
	Parent   artifactwire.LiveCompositeParent
	Recovery artifactwire.SelectiveRecovery
	Final    []byte
	Manifest []byte
	Receipt  []byte
	Support  map[string]ports.ImmutablePublicationArtifact
}

// ValidateLiveCompositeLineage binds the physical retention edge to the
// immediate parent committed in the final and recovery documents.
func ValidateLiveCompositeLineage(parent artifactwire.LiveCompositeParent, edge artifactwire.LineageEdge) error {
	if edge.ParentRunID == nil || *edge.ParentRunID != parent.RunID || edge.SourceRunID != nil ||
		edge.SourceReviewID != nil || edge.SourceRecoveryManifestSHA256 != nil || edge.SourceKind != "" ||
		edge.SourceAttemptID != nil || edge.SourceFindingRef != nil || edge.ReplayMode != nil {
		return fmt.Errorf("live composite lineage edge differs from its immediate parent")
	}
	return nil
}

// EncodeCompositeSelectiveRecovery preserves the original comparison input
// while binding the accepted origins and this step's execution observations.
func EncodeCompositeSelectiveRecovery(doc artifactwire.CompositeSelectiveRecovery) ([]byte, error) {
	if err := validateCompositeRecovery(doc); err != nil {
		return nil, err
	}
	base, err := EncodeSelectiveRecovery(doc.SelectiveRecovery)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(base, &fields); err != nil {
		return nil, err
	}
	fields["live_composition"], err = json.Marshal(doc.Composition)
	if err != nil {
		return nil, err
	}
	fields["execution_artist"], err = json.Marshal(doc.Artist)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

func DecodeCompositeSelectiveRecovery(raw []byte) (artifactwire.CompositeSelectiveRecovery, error) {
	var doc artifactwire.CompositeSelectiveRecovery
	if err := strictjson.DecodeObject(raw, &doc); err != nil {
		return doc, err
	}
	return doc, validateCompositeRecovery(doc)
}

func validateCompositeRecovery(doc artifactwire.CompositeSelectiveRecovery) error {
	source, sourceErr := DecodeRecoverySource(doc.Source)
	if doc.SchemaVersion != artifactwire.SelectiveRecoveryV2 || doc.ProjectBinding == nil ||
		!validRecoveryDigest(doc.SourceIdentitySHA256) || !source.Git() || sourceErr != nil {
		return fmt.Errorf("invalid composite recovery identity")
	}
	if _, err := domain.ParseProjectBinding(*doc.ProjectBinding); err != nil {
		return err
	}
	if _, err := domain.ParseSessionID(doc.SessionID); err != nil {
		return err
	}
	if _, err := domain.ParseRunID(doc.RunID); err != nil {
		return err
	}
	if err := validateRecoveryPolicyInputs(doc.SelectiveRecovery); err != nil {
		return err
	}
	parent := doc.Composition.Parent
	if _, err := domain.ParseSessionID(parent.SessionID); err != nil {
		return err
	}
	if _, err := domain.ParseRunID(parent.RunID); err != nil || parent.RunID == doc.RunID {
		return fmt.Errorf("invalid composite parent run")
	}
	if _, err := domain.ParseReviewID(parent.ReviewID); err != nil {
		return err
	}
	if _, err := domain.ParsePublicationReceipt(parent.Receipt); err != nil {
		return err
	}

	originFindingIDs := make(map[string]bool)
	previousRole := -1
	var retained, accepted int
	for _, origin := range doc.Composition.Origins {
		index := slices.IndexFunc(doc.Policy.Roster, func(row artifactwire.RecoveryRole) bool { return row.Role == origin.Role })
		if index <= previousRole || !validRecoveryDigest(origin.SourceIdentitySHA256) || !validRecoveryDigest(origin.ExecutionReceipt) ||
			!validRecoveryDigest(origin.ObservationSHA256) {
			return fmt.Errorf("invalid or unordered composite role origin")
		}
		previousRole = index
		if _, err := domain.ParseSessionID(origin.SessionID); err != nil {
			return err
		}
		if _, err := domain.ParseRunID(origin.RunID); err != nil {
			return err
		}
		if _, err := domain.ParseReviewID(origin.ReviewID); err != nil {
			return err
		}
		if _, err := domain.ParseAttemptID(origin.AttemptID); err != nil {
			return err
		}
		observed, err := DecodeRecoverySource(origin.Source)
		if err != nil || observed != source || origin.ProviderInstance != doc.Policy.Roster[index].Route.Instance {
			return fmt.Errorf("composite origin disagrees with admitted recovery policy")
		}
		if (origin.Role == string(domain.RoleArtist)) != (origin.Artist != nil) {
			return fmt.Errorf("composite origin has an invalid artist observation")
		}
		if origin.RunID == doc.RunID {
			if origin.SessionID != doc.SessionID || origin.PublicationReceipt != nil || origin.SourceIdentitySHA256 != doc.SourceIdentitySHA256 {
				return fmt.Errorf("invalid local execution origin")
			}
			if origin.Artist != nil && !reflect.DeepEqual(origin.Artist, doc.Artist) {
				return fmt.Errorf("local artist origin differs from execution observation")
			}
			accepted++
		} else {
			if origin.PublicationReceipt == nil || !validRecoveryDigest(*origin.PublicationReceipt) {
				return fmt.Errorf("missing retained origin publication receipt")
			}
			retained++
		}
		seen := make(map[string]bool, len(origin.FindingBindings))
		for _, binding := range origin.FindingBindings {
			if binding.FindingID == "" || binding.OriginFindingID == "" || originFindingIDs[binding.FindingID] || seen[binding.OriginFindingID] {
				return fmt.Errorf("duplicate or absent composite finding identity")
			}
			originFindingIDs[binding.FindingID], seen[binding.OriginFindingID] = true, true
		}
	}
	if accepted == 0 || retained == 0 {
		return fmt.Errorf("composite requires retained and newly accepted roles")
	}
	return nil
}

// ValidateLiveCompositeSupport binds the final, manifest and copied support at
// the writer, restart and reader boundaries. read accepts full run-scoped paths.
func ValidateLiveCompositeSupport(
	ctx context.Context, validator validation.SchemaValidator, run ports.PublicationRun,
	finalBytes, manifestBytes, indexBytes []byte, read func(string) ([]byte, error),
) (artifactwire.CompositeSelectiveRecovery, error) {
	var zero artifactwire.CompositeSelectiveRecovery
	var final struct {
		ordinaryRecoveryFinal
		ReviewID    string                            `json:"review_id"`
		Composition artifactwire.LiveComposition      `json:"live_composition"`
		Lineage     artifactwire.ImmutableLineage     `json:"immutable_lineage"`
		Extraction  domain.StructuredExtractionStatus `json:"structured_extraction_status"`
		Findings    []struct {
			ID       string          `json:"id"`
			Role     string          `json:"role"`
			Provider string          `json:"provider_instance"`
			Severity domain.Severity `json:"severity"`
			Evidence []struct {
				Source struct {
					SessionID string `json:"session_id"`
					RunID     string `json:"run_id"`
					ReviewID  string `json:"review_id"`
					FindingID string `json:"finding_id"`
					Digest    string `json:"source_identity_sha256"`
				} `json:"source"`
				Current struct {
					Quote string `json:"quote"`
					Side  string `json:"side"`
				} `json:"current"`
				Visual *artifactwire.VisualEvidence `json:"visual,omitempty"`
			} `json:"evidence"`
		} `json:"findings"`
	}
	var manifest struct {
		ordinaryRecoveryManifest
		SessionID   string                            `json:"session_id"`
		RunID       string                            `json:"run_id"`
		Composition artifactwire.LiveComposition      `json:"live_composition"`
		Lineage     artifactwire.ImmutableLineage     `json:"immutable_lineage"`
		Selected    []string                          `json:"selected_roles"`
		Required    []string                          `json:"required_roles"`
		Reports     []artifactwire.ManifestRoleReport `json:"role_reports"`
		Blocks      []artifactwire.QualificationBlock `json:"qualification_blocks"`
		Coverage    domain.CoverageStatus             `json:"coverage_status"`
		CI          domain.CIDecision                 `json:"ci_decision"`
		Content     domain.ContentVerdict             `json:"content_verdict"`
		Extraction  domain.StructuredExtractionStatus `json:"structured_extraction_status"`
		ExitCode    domain.OperationalExitCode        `json:"exit_code"`
	}
	if err := json.Unmarshal(finalBytes, &final); err != nil {
		return zero, err
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return zero, err
	}
	if final.SchemaVersion != artifactwire.CompositeReviewArtifactV3 || manifest.SchemaVersion != artifactwire.CompositeRunManifestV3 ||
		final.SessionID != run.SessionID().String() || final.RunID != run.RunID().String() || manifest.SessionID != final.SessionID ||
		manifest.RunID != final.RunID || !reflect.DeepEqual(final.Composition, manifest.Composition) || !reflect.DeepEqual(final.Lineage, manifest.Lineage) ||
		final.Lineage.ParentRunID == nil || *final.Lineage.ParentRunID != final.Composition.Parent.RunID || final.Coverage != manifest.Coverage ||
		final.CI != manifest.CI || final.Content != manifest.Content || final.Extraction != manifest.Extraction || final.Target.Live.NoChange {
		return zero, fmt.Errorf("live composite final and manifest do not agree")
	}
	prefix := artifactwire.RunPath(final.SessionID, final.RunID, "")
	if ref := manifest.Index.Support; ref.Path != prefix+artifactwire.SupportIndexPath || ref.SHA256 != RecoveryDigest(indexBytes) {
		return zero, fmt.Errorf("live composite support index is unbound")
	}
	schema, _ := ports.ParseAssetID(artifactwire.SupportIndexV6Schema)
	if err := validator.Validate(ctx, schema, indexBytes); err != nil {
		return zero, err
	}
	var index artifactwire.SupportIndex
	if err := strictjson.DecodeObject(indexBytes, &index); err != nil {
		return zero, err
	}
	identities := make(map[string]string, len(index.Artifacts))
	sourceArtifacts := make(map[string]ports.ImmutablePublicationArtifact)
	for _, item := range index.Artifacts {
		path, err := ports.NewSafeRelativePath(item.Path)
		if err != nil {
			return zero, err
		}
		kind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), path)
		if err != nil || identities[item.Path] != "" || !validRecoveryDigest(item.SHA256) {
			return zero, fmt.Errorf("invalid or duplicate live composite support path")
		}
		switch kind {
		case ports.RunSupportArtifactSupportIndex, ports.RunSupportArtifactCapturedArchive, ports.RunSupportArtifactCapturedBlob,
			ports.RunSupportArtifactCaptureManifest, ports.RunSupportArtifactRecoveryBlob, ports.RunSupportArtifactRecoveryManifest,
			ports.RunSupportArtifactTargetManifest, ports.RunSupportArtifactTargetBytes, ports.RunSupportArtifactCompositeMetadata:
			return zero, fmt.Errorf("foreign support kind in live composite")
		}
		identities[item.Path] = item.SHA256
		data, err := read(item.Path)
		if err != nil || RecoveryDigest(data) != item.SHA256 {
			return zero, fmt.Errorf("live composite support is missing or changed: %w", err)
		}
		if kind == ports.RunSupportArtifactSourceImage || kind == ports.RunSupportArtifactLiveSource {
			artifact, err := ports.NewImmutablePublicationArtifact(path, item.SHA256, data)
			if err != nil {
				return zero, err
			}
			sourceArtifacts[item.Path] = artifact
		}
	}
	source, err := liveCompositeSourceMetadata(finalBytes)
	if err != nil {
		return zero, err
	}
	if err := evidence.VerifyCompositeLiveSourceArtifacts(source, run.SessionID(), run.RunID(), sourceArtifacts); err != nil {
		return zero, err
	}
	images := make(map[string]bool)
	for _, image := range source.BinaryEvidence {
		images[image.OrderKey()] = true
	}
	boundRead := func(path string) ([]byte, error) {
		path = prefix + path
		data, err := read(path)
		if err != nil || identities[path] == "" || RecoveryDigest(data) != identities[path] {
			return nil, fmt.Errorf("unbound live composite member: %w", err)
		}
		return data, nil
	}
	if !bytes.Equal(final.Recovery, manifest.Recovery) {
		return zero, fmt.Errorf("composite recovery bindings differ")
	}
	var recoveryBinding artifactwire.ArtifactIdentity
	if err := strictjson.DecodeObject(final.Recovery, &recoveryBinding); err != nil ||
		recoveryBinding.Path != artifactwire.SelectiveRecoveryPath || recoveryBinding.SHA256 != identities[prefix+artifactwire.SelectiveRecoveryPath] {
		return zero, fmt.Errorf("composite recovery binding is invalid")
	}
	recovery, err := boundRead(artifactwire.SelectiveRecoveryPath)
	if err != nil {
		return zero, err
	}
	schema, _ = ports.ParseAssetID(artifactwire.SelectiveRecoveryV2Schema)
	if err := validator.Validate(ctx, schema, recovery); err != nil {
		return zero, err
	}
	doc, err := DecodeCompositeSelectiveRecovery(recovery)
	if err != nil {
		return zero, err
	}
	if doc.SessionID != final.SessionID || doc.RunID != final.RunID || doc.SourceIdentitySHA256 != final.Target.Live.SHA256 ||
		!reflect.DeepEqual(doc.Composition, final.Composition) || len(doc.Policy.Roster) != len(final.Roles) ||
		len(manifest.Selected) != len(final.Roles) || final.Threshold.RequestChangesAtOrAbove != doc.Policy.CI.Threshold {
		return zero, fmt.Errorf("composite recovery metadata is not bound to the final")
	}

	origins := make(map[string]artifactwire.LiveCompositeRoleOrigin, len(doc.Composition.Origins))
	findingBindings := make(map[string]artifactwire.LiveFindingBinding)
	findingRoles := make(map[string]string)
	localObservation := evidence.LiveImageObservationSHA256(final.Provenance.Production.SourceTerminalReceipt)
	for _, origin := range doc.Composition.Origins {
		origins[origin.Role] = origin
		if origin.RunID == final.RunID && (origin.ReviewID != final.ReviewID || origin.ObservationSHA256 != localObservation) {
			return zero, fmt.Errorf("local role origin names another review or observation")
		}
		for _, binding := range origin.FindingBindings {
			findingBindings[binding.FindingID] = binding
			findingRoles[binding.FindingID] = origin.Role
		}
	}
	var required []string
	coverage := domain.CoverageComplete
	summaries := make([]domain.RoleResultSummary, 0, len(final.Roles))
	for i, role := range final.Roles {
		policy := doc.Policy.Roster[i]
		if role.Role != policy.Role || role.Required != policy.Required || role.Role != manifest.Selected[i] {
			return zero, fmt.Errorf("composite role differs from the original roster")
		}
		if role.Required {
			required = append(required, role.Role)
		}
		origin, hasOrigin := origins[role.Role]
		summaries = append(summaries, domain.RoleResultSummary{Role: domain.Role(role.Role), Selected: true, Required: role.Required, Valid: hasOrigin,
			Degraded: role.Outcome == "degraded", ReportsOnly: origin.ReportsOnly})
		if !hasOrigin {
			coverage = domain.CoverageIncomplete
		} else if role.Outcome == "degraded" && coverage == domain.CoverageComplete {
			coverage = domain.CoverageDegraded
		}
		if accepted := role.Outcome == "completed" || role.Outcome == "degraded"; accepted != hasOrigin {
			return zero, fmt.Errorf("composite accepted role differs from origin inventory")
		}
		if hasOrigin {
			if role.AttemptID == nil || *role.AttemptID != origin.AttemptID || role.ProviderInstance == nil ||
				*role.ProviderInstance != origin.ProviderInstance || len(role.ValidFindingIDs) != len(origin.FindingBindings) {
				return zero, fmt.Errorf("composite origin has an incompatible role binding")
			}
			for j, id := range role.ValidFindingIDs {
				if id != origin.FindingBindings[j].FindingID {
					return zero, fmt.Errorf("composite finding is not bound to its accepted role")
				}
			}
		}
	}
	if !slices.Equal(required, manifest.Required) {
		return zero, fmt.Errorf("composite required-role roster changed")
	}
	extraction := domain.ComputeStructuredExtractionStatus(summaries)
	content := domain.ContentNoFindings
	if extraction == domain.StructuredExtractionReportsOnly || extraction == domain.StructuredExtractionMixed {
		content = domain.ContentReportsOnly
	}
	if len(findingBindings) != len(final.Findings) {
		return zero, fmt.Errorf("composite finding inventory differs from origin bindings")
	}
	var normalized struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(finalBytes, &normalized); err != nil {
		return zero, err
	}
	for i, finding := range final.Findings {
		origin, ok := origins[finding.Role]
		binding, bound := findingBindings[finding.ID]
		if !ok || !bound || finding.Role != findingRoles[finding.ID] || finding.Provider != origin.ProviderInstance ||
			finding.ID != fmt.Sprintf("F%03d", i+1) || !finding.Severity.Valid() || len(finding.Evidence) == 0 {
			return zero, fmt.Errorf("invalid normalized composite finding")
		}
		metadata, err := boundRead("excerpts/" + artifactwire.FindingName(finding.ID))
		if err != nil || !bytes.Equal(bytes.TrimSpace(metadata), normalized.Findings[i]) {
			return zero, fmt.Errorf("composite normalized finding support differs: %w", err)
		}
		if i > 0 && final.Findings[i-1].Severity.Rank() < finding.Severity.Rank() {
			return zero, fmt.Errorf("composite finding order differs from severity order")
		}
		if finding.Severity.Rank() >= domain.Severity(doc.Policy.CI.Threshold).Rank() {
			content = domain.ContentRequestChanges
		} else if content != domain.ContentRequestChanges {
			content = domain.ContentFindingsPresent
		}
		for j, item := range finding.Evidence {
			if item.Source.SessionID != origin.SessionID || item.Source.RunID != origin.RunID || item.Source.ReviewID != origin.ReviewID ||
				item.Source.FindingID != binding.OriginFindingID || item.Source.Digest != origin.SourceIdentitySHA256 {
				return zero, fmt.Errorf("composite evidence belongs to a different origin")
			}
			if item.Visual != nil {
				image := evidence.LiveBinaryObservation{
					Side: item.Current.Side, Path: item.Visual.Path, SHA256: item.Visual.SHA256, ObservationSHA256: origin.ObservationSHA256,
				}
				if !images[image.OrderKey()] {
					return zero, fmt.Errorf("composite visual reference lacks its role's binary observation")
				}
			}
			data, err := boundRead("excerpts/" + artifactwire.EvidenceExcerptName(finding.ID, j+1))
			if err != nil || !bytes.Equal(data, []byte(item.Current.Quote)) {
				return zero, fmt.Errorf("composite evidence excerpt differs: %w", err)
			}
		}
	}
	ci, exit := domain.CIPass, domain.ExitCommittedPass
	if content == domain.ContentRequestChanges && doc.Policy.CI.RequestChangesFails ||
		coverage == domain.CoverageDegraded && doc.Policy.CI.DegradedReviewFails ||
		coverage == domain.CoverageIncomplete && doc.Policy.CI.IncompleteReviewFails {
		ci, exit = domain.CIFail, domain.ExitCommittedCIRejected
	}
	if coverage == domain.CoverageIncomplete {
		exit = domain.ExitIncompleteCoverage
	}
	if final.Coverage != coverage || final.Extraction != extraction || final.Content != content || final.CI != ci || manifest.ExitCode != exit {
		return zero, fmt.Errorf("composite outcome does not match original review policy")
	}

	if len(manifest.Reports) != len(origins) {
		return zero, fmt.Errorf("composite report inventory differs from accepted roles")
	}
	reported := make(map[string]bool, len(origins))
	for _, report := range manifest.Reports {
		origin, ok := origins[report.Role]
		path := "role-reports/" + report.Role + ".md"
		if !ok || reported[report.Role] || report.Path != path || report.SHA256 != identities[prefix+path] ||
			report.AttemptID != origin.AttemptID || report.ProviderInstance != origin.ProviderInstance {
			return zero, fmt.Errorf("invalid or unbound composite report")
		}
		data, err := boundRead(path)
		if err != nil || report.ByteLength != len(data) || len(data) == 0 {
			return zero, fmt.Errorf("composite report length differs: %w", err)
		}
		reported[report.Role] = true
	}

	local := make(map[string]artifactwire.ManifestAttempt)
	for _, attempt := range manifest.Attempts {
		if _, exists := local[attempt.AttemptID]; exists {
			return zero, fmt.Errorf("duplicate local composite attempt")
		}
		if origin, exists := origins[attempt.Role]; exists && origin.RunID != final.RunID {
			return zero, fmt.Errorf("retained role has a child attempt")
		}
		local[attempt.AttemptID] = attempt
	}
	for _, origin := range origins {
		if origin.RunID == final.RunID {
			attempt, ok := local[origin.AttemptID]
			reportsOnly, valid := domain.ClassifySuccessfulAttemptExtraction(domain.ParseState(attempt.ParseState), domain.ValidationState(attempt.ValidationState))
			if !ok || attempt.Role != origin.Role || attempt.ProviderInstance != origin.ProviderInstance ||
				attempt.State != string(domain.AttemptSucceeded) || identities[prefix+attempt.Path] != origin.ExecutionReceipt ||
				!valid || reportsOnly != origin.ReportsOnly {
				return zero, fmt.Errorf("local composite origin lacks a validated attempt")
			}
		} else if err := verifyCopiedLiveOrigin(validator, ctx, origin, *doc.ProjectBinding, boundRead); err != nil {
			return zero, err
		}
	}
	if err := matchOrdinaryInvocations(manifest.Attempts, doc.Execution.Invocations, boundRead); err != nil {
		return zero, err
	}
	if err := matchOrdinaryRequirements(ctx, validator, final.ordinaryRecoveryFinal, manifest.ordinaryRecoveryManifest, prefix, identities, boundRead); err != nil {
		return zero, err
	}
	return doc, nil
}

func liveCompositeSourceMetadata(raw []byte) (*evidence.LiveSourceMetadata, error) {
	var document struct {
		Target struct {
			Live *evidence.LiveSourceMetadata `json:"live_source"`
		} `json:"target"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if document.Target.Live == nil {
		return nil, fmt.Errorf("composite source metadata is absent")
	}
	return document.Target.Live, nil
}

func verifyCopiedLiveOrigin(
	validator validation.SchemaValidator, ctx context.Context, origin artifactwire.LiveCompositeRoleOrigin, binding string,
	read func(string) ([]byte, error),
) error {
	raw, err := read(artifactwire.LiveOriginReceiptPath(origin.Role))
	if err != nil {
		return err
	}
	var receipt struct {
		SchemaVersion string `json:"schema_version"`
		SessionID     string `json:"session_id"`
		RunID         string `json:"run_id"`
		ReviewID      string `json:"review_id"`
		SourceSHA256  string `json:"source_identity_sha256"`
		Binding       string `json:"project_binding"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return err
	}
	switch receipt.SchemaVersion {
	case "mulgae-publication-receipt.v2", "mulgae-publication-receipt.v3":
	default:
		return fmt.Errorf("unsupported copied origin receipt")
	}
	asset, _ := ports.ParseAssetID("https://mulgae.local/schemas/" + receipt.SchemaVersion + ".schema.json")
	if err := validator.Validate(ctx, asset, raw); err != nil {
		return err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return err
	}
	digest := RecoveryDigest(append([]byte(receipt.SchemaVersion+"\x00"), compact.Bytes()...))
	if origin.PublicationReceipt == nil || digest != *origin.PublicationReceipt || binding != receipt.Binding ||
		origin.SessionID != receipt.SessionID || origin.RunID != receipt.RunID || origin.ReviewID != receipt.ReviewID ||
		origin.SourceIdentitySHA256 != receipt.SourceSHA256 {
		return fmt.Errorf("copied origin receipt belongs to a different observation")
	}
	return nil
}
