package publication

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type LiveCompositeCandidate struct {
	pending      PreparedLiveCandidate
	parent       coreapp.LiveCompositeParentMaterial
	recovery     artifactwire.CompositeSelectiveRecovery
	requirements validation.RequirementResults
	// contextRefs is nil only for the legacy builder, which writes composite
	// run manifest v3 exactly as releases before context refs did.
	contextRefs *domain.ConstrainedContextRefs
	digest      string
}

// PrepareLiveComposite binds a resume's pending candidate to its verified
// parent. refs are the resume invocation's own caller refs, never the
// parent's; composite run manifest v4 records them. A nil refs is the legacy
// builder: it writes composite run manifest v3 with the digest material
// earlier releases used, so tests can produce the records those releases left
// behind. Production code must never pass nil: every non-test call passes refs
// as an address expression, and an architecture test enforces this.
func PrepareLiveComposite(
	pending PreparedLiveCandidate, parent coreapp.LiveCompositeParentMaterial,
	execution artifactwire.RecoveryExecution, artist *artifactwire.RecoveryArtist, requirements validation.RequirementResults,
	refs *domain.ConstrainedContextRefs,
) (LiveCompositeCandidate, error) {
	if !pending.Valid() || parent.Parent.Receipt == "" || len(parent.Receipt) == 0 ||
		pending.candidate.target.sha256 != parent.Recovery.SourceIdentitySHA256 || len(parent.Recovery.Policy.Roster) < 2 ||
		pending.candidate.contextRefFormat || refs != nil && refs.Len() > domain.ContextRefRecordLimit {
		return LiveCompositeCandidate{}, fmt.Errorf("invalid live composite inputs")
	}
	recovery := artifactwire.CompositeSelectiveRecovery{SelectiveRecovery: parent.Recovery, Artist: artist}
	recovery.SchemaVersion = artifactwire.SelectiveRecoveryV2
	recovery.SessionID, recovery.RunID = pending.SessionID().String(), pending.RunID().String()
	recovery.Execution = execution
	recovery.Composition.Parent = parent.Parent
	requirementHashes := make([]string, 0)
	for _, content := range requirements.Contents() {
		requirementHashes = append(requirementHashes, coreapp.RecoveryDigest(content))
	}
	type compositeMaterial struct {
		Pending, Parent string
		Execution       artifactwire.RecoveryExecution
		Artist          *artifactwire.RecoveryArtist
		Requirements    []string
	}
	base := compositeMaterial{pending.ValidatedCandidateSHA256(), parent.Parent.Receipt, execution, artist, requirementHashes}
	var material []byte
	var err error
	if refs == nil {
		material, err = json.Marshal(base)
	} else {
		material, err = json.Marshal(struct {
			compositeMaterial
			ContextRefs []string
		}{base, refs.RawValues()})
	}
	if err != nil {
		return LiveCompositeCandidate{}, err
	}
	var recorded *domain.ConstrainedContextRefs
	if refs != nil {
		copied := *refs
		recorded = &copied
	}
	return LiveCompositeCandidate{pending: pending, parent: parent, recovery: recovery, requirements: requirements, contextRefs: recorded, digest: coreapp.RecoveryDigest(material)}, nil
}

func (candidate LiveCompositeCandidate) Valid() bool { return candidate.digest != "" }
func (candidate LiveCompositeCandidate) SessionID() domain.SessionID {
	return candidate.pending.SessionID()
}
func (candidate LiveCompositeCandidate) RunID() domain.RunID              { return candidate.pending.RunID() }
func (candidate LiveCompositeCandidate) ValidatedCandidateSHA256() string { return candidate.digest }

func (service *Service) PublishLiveCompositeObserved(ctx context.Context, root ports.AnchoredRoot, candidate LiveCompositeCandidate, observer LifecycleObserver) (PublicationResult, error) {
	return service.publishNextCandidate(ctx, root, candidate, observer)
}

func (service *Service) abortLiveComposite(ctx context.Context, root ports.AnchoredRoot, candidate LiveCompositeCandidate) error {
	aborter, ok := service.store.(interface {
		AbortResumePublication(context.Context, ports.PublicationRun) error
	})
	if !ok {
		return nil
	}
	run, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		return err
	}
	if err := aborter.AbortResumePublication(context.WithoutCancel(ctx), run); err != nil {
		return publicationFailure("publish.resume_abort", domain.FailureArtifact, "resume abort could not be recorded", err)
	}
	return nil
}

type liveCompositeFinal = finalReviewWire
type liveCompositeManifest = runManifestWire

func validateLiveCompositeBundle(bundle PublicationBundle) error {
	var manifest liveCompositeManifest
	if err := json.Unmarshal(bundle.manifest.Bytes(), &manifest); err != nil {
		return err
	}
	if !artifactwire.CompositeManifestFormat(manifest.SchemaVersion) || manifest.Composition == nil ||
		manifest.FinalReview.SHA256 != bundle.final.Identity().SHA256() || bundle.staged.SHA256() != bundle.final.Identity().SHA256() ||
		manifest.CompositeIdentity.LineageEdge.SHA256 != bundle.lineageEdge.SHA256() || !validNormalExit(manifest.ExitCode) {
		return fmt.Errorf("invalid assembled live composite authority")
	}
	return nil
}

func (candidate LiveCompositeCandidate) Build(ctx context.Context, validator SchemaValidator, id domain.ReviewID, created time.Time, epoch uint64) (PublicationBundle, error) {
	var parent liveCompositeFinal
	var parentManifest liveCompositeManifest
	if err := json.Unmarshal(candidate.parent.Final, &parent); err != nil {
		return PublicationBundle{}, err
	}
	if err := json.Unmarshal(candidate.parent.Manifest, &parentManifest); err != nil {
		return PublicationBundle{}, err
	}
	retained := make(map[domain.Role]bool)
	for _, role := range parent.RoleOutcomes {
		retained[domain.Role(role.Role)] = acceptedLiveRole(role)
	}
	retainedImages := parent.Target.LiveSource.BinaryEvidence
	working := candidate.pending
	if candidate.recovery.Inputs.Requirements != nil {
		if !candidate.requirements.Valid() || candidate.requirements.Input().SHA256() != candidate.recovery.Inputs.Requirements.SHA256 {
			return PublicationBundle{}, fmt.Errorf("composite requirements input differs from the parent")
		}
		input := candidate.requirements.Input()
		metadata := candidate.parent.Support[validation.RequirementsSupportPath]
		evaluation, refs, err := validation.DecodeRequirementsSupport(ctx, validator, metadata.Bytes(), input.Bytes(), input.Requirements(), false)
		if err != nil {
			return PublicationBundle{}, err
		}
		contents := make([][]byte, len(refs))
		for i, ref := range refs {
			contents[i] = candidate.parent.Support[ref.Path()].Bytes()
		}
		merged, err := validation.RetainRequirementAnswers(candidate.requirements, evaluation, contents, retained)
		if err != nil {
			return PublicationBundle{}, err
		}
		roster := make([]domain.Role, len(candidate.recovery.Policy.Roster))
		for i, role := range candidate.recovery.Policy.Roster {
			roster[i] = domain.Role(role.Role)
		}
		working, err = withRequirements(working, merged, roster, retainedImages)
		if err != nil {
			return PublicationBundle{}, err
		}
	}
	pending := working.candidate
	paths, err := publicationPaths(candidate.SessionID(), candidate.RunID(), id, epoch)
	if err != nil {
		return PublicationBundle{}, err
	}
	createdAt, err := canonicalTime(created)
	if err != nil {
		return PublicationBundle{}, err
	}
	parentRun, err := domain.ParseRunID(candidate.parent.Parent.RunID)
	if err != nil {
		return PublicationBundle{}, err
	}
	pending.lineage = preparedLineage{runType: domain.RunTypeComposite, parentRunID: &parentRun}
	edge, err := pending.buildLineageEdge(paths, id)
	if err != nil {
		return PublicationBundle{}, err
	}
	finalRaw, err := pending.buildFinalBytes(id, createdAt, edge)
	if err != nil {
		return PublicationBundle{}, err
	}
	var final liveCompositeFinal
	if err := json.Unmarshal(finalRaw, &final); err != nil {
		return PublicationBundle{}, err
	}
	attemptSource := pending
	attemptSource.recoveryFormat = true
	localAttempts, err := attemptSource.buildAttemptArtifacts()
	if err != nil {
		return PublicationBundle{}, err
	}
	localReports, err := pending.buildRoleReports()
	if err != nil {
		return PublicationBundle{}, err
	}
	copies := append(localAttempts, localReports...)
	copies, err = pending.buildLiveSupport(copies)
	if err != nil {
		return PublicationBundle{}, err
	}
	copies, err = pending.buildRequirementsSupport(copies)
	if err != nil {
		return PublicationBundle{}, err
	}
	artifacts := make(map[string]ports.ImmutablePublicationArtifact)
	prefix := artifactwire.RunPath(candidate.SessionID().String(), candidate.RunID().String(), "")
	for _, artifact := range copies {
		artifacts[strings.TrimPrefix(artifact.Path().String(), prefix)] = artifact
	}
	put := func(path string, data []byte) error {
		if _, present := artifacts[path]; present {
			return fmt.Errorf("duplicate live composite support path %s", path)
		}
		safe, err := ports.NewSafeRelativePath(prefix + path)
		if err != nil {
			return err
		}
		artifact, err := immutableArtifact(safe, data)
		if err != nil {
			return err
		}
		artifacts[path] = artifact
		return nil
	}
	localObservation := evidence.LiveImageObservationSHA256(final.Provenance.LiveProduction.SourceTerminalReceipt)
	parentObservation := evidence.LiveImageObservationSHA256(parent.Provenance.LiveProduction.SourceTerminalReceipt)
	for i := range final.Target.LiveSource.BinaryEvidence {
		final.Target.LiveSource.BinaryEvidence[i].ObservationSHA256 = localObservation
	}
	if len(retainedImages) != 0 {
		parentPrefix := artifactwire.RunPath(candidate.parent.Parent.SessionID, candidate.parent.Parent.RunID, "")
		for _, image := range retainedImages {
			path := strings.TrimPrefix(image.ArtifactPath, parentPrefix)
			member := candidate.parent.Support[path]
			if !member.Valid() || member.SHA256() != image.SHA256 {
				return PublicationBundle{}, fmt.Errorf("retained binary observation lacks bound bytes")
			}
			if !artifacts[path].Valid() {
				if err := put(path, member.Bytes()); err != nil {
					return PublicationBundle{}, err
				}
			}
			if image.ObservationSHA256 == "" {
				image.ObservationSHA256 = parentObservation
			}
			image.ArtifactPath = prefix + path
			final.Target.LiveSource.BinaryEvidence = append(final.Target.LiveSource.BinaryEvidence, image)
		}
	}
	slices.SortFunc(final.Target.LiveSource.BinaryEvidence, func(a, b liveBinaryEvidenceWire) int {
		return strings.Compare(a.OrderKey(), b.OrderKey())
	})

	var roles []roleOutcomeWire
	var findings []compositeFinding
	var orderedFindings []finalFindingWire
	var reports []manifestRoleReportWire
	origins := make([]artifactwire.LiveCompositeRoleOrigin, 0, len(candidate.recovery.Policy.Roster))
	localResultAttempts := pending.manifestAttempts()
	localReportMetadata := pending.manifestRoleReports()
	newCount, retainedCount := 0, 0
	for _, policy := range candidate.recovery.Policy.Roster {
		parentRole := slices.IndexFunc(parent.RoleOutcomes, func(role roleOutcomeWire) bool { return role.Role == policy.Role })
		if parentRole < 0 {
			return PublicationBundle{}, fmt.Errorf("live composite role missing from parent")
		}
		row := parent.RoleOutcomes[parentRole]
		retained := acceptedLiveRole(row)
		roleFindings := parent.Findings
		roleReports := parentManifest.RoleReports
		if !retained {
			index := slices.IndexFunc(final.RoleOutcomes, func(role roleOutcomeWire) bool { return role.Role == policy.Role })
			if index < 0 {
				return PublicationBundle{}, fmt.Errorf("pending composite role missing terminal outcome")
			}
			row = final.RoleOutcomes[index]
			roleFindings = final.Findings
			roleReports = localReportMetadata
		}
		row.Required = policy.Required
		row.ValidFindingIDs = []string{}
		if !acceptedLiveRole(row) {
			roles = append(roles, row)
			continue
		}

		role, attempt := row.Role, *row.AttemptID
		attemptPath := artifactwire.AttemptPath(attempt, "status.json")
		reportPath := artifactwire.RoleReportPath(role)
		origin := artifactwire.LiveCompositeRoleOrigin{
			Role: role, AttemptID: attempt, ProviderInstance: *row.ProviderInstance,
			SessionID: candidate.SessionID().String(), RunID: candidate.RunID().String(), ReviewID: id.String(),
			Source: candidate.recovery.Source, SourceIdentitySHA256: candidate.recovery.SourceIdentitySHA256,
			ExecutionReceipt: artifacts[attemptPath].SHA256(), ObservationSHA256: localObservation, FindingBindings: []artifactwire.LiveFindingBinding{},
		}
		if domain.Role(role) == domain.RoleArtist {
			origin.Artist = candidate.recovery.Artist
			if retained {
				origin.Artist = candidate.parent.Recovery.Inputs.Artist
			}
		}
		previousIDs := make(map[string]string)
		if retained {
			retainedCount++
			origin.SessionID, origin.RunID, origin.ReviewID = candidate.parent.Parent.SessionID, candidate.parent.Parent.RunID, candidate.parent.Parent.ReviewID
			origin.ExecutionReceipt = candidate.parent.Support[attemptPath].SHA256()
			origin.ObservationSHA256 = parentObservation
			digest := candidate.parent.Parent.Receipt
			origin.PublicationReceipt = &digest
			copiedReceipt := candidate.parent.Receipt
			if parent.Composition != nil {
				index := slices.IndexFunc(parent.Composition.Origins, func(item artifactwire.LiveCompositeRoleOrigin) bool { return item.Role == role })
				if index < 0 {
					return PublicationBundle{}, fmt.Errorf("accepted parent role lacks origin")
				}
				origin = parent.Composition.Origins[index]
				for _, bind := range origin.FindingBindings {
					previousIDs[bind.FindingID] = bind.OriginFindingID
				}
				if origin.RunID == candidate.parent.Parent.RunID {
					origin.PublicationReceipt = &digest
				} else {
					copiedReceipt = candidate.parent.Support[artifactwire.LiveOriginReceiptPath(role)].Bytes()
				}
			} else {
				origin.ReportsOnly, err = compositeAttemptExtraction(parentManifest.Attempts, attempt)
				if err != nil {
					return PublicationBundle{}, err
				}
			}
			origin.FindingBindings = []artifactwire.LiveFindingBinding{}
			if err := put(reportPath, candidate.parent.Support[reportPath].Bytes()); err != nil {
				return PublicationBundle{}, err
			}
			if err := put(artifactwire.LiveOriginReceiptPath(role), copiedReceipt); err != nil {
				return PublicationBundle{}, err
			}
		} else {
			newCount++
			origin.ReportsOnly, err = compositeAttemptExtraction(localResultAttempts, attempt)
			if err != nil {
				return PublicationBundle{}, err
			}
		}
		report := artifacts[reportPath]
		reportIndex := slices.IndexFunc(roleReports, func(item manifestRoleReportWire) bool { return item.Role == role })
		if reportIndex < 0 || roleReports[reportIndex].SHA256 != report.SHA256() || roleReports[reportIndex].ByteLength != report.ByteLength() {
			return PublicationBundle{}, fmt.Errorf("accepted role lacks its verified report")
		}
		reports = append(reports, roleReports[reportIndex])
		for _, finding := range roleFindings {
			if finding.Role != role {
				continue
			}
			if len(finding.Evidence) == 0 {
				return PublicationBundle{}, fmt.Errorf("composite finding has no verified evidence")
			}
			originalID := finding.ID
			if previous := previousIDs[originalID]; previous != "" {
				originalID = previous
			}
			findings = append(findings, compositeFinding{
				finding: finding, originID: originalID, retained: retained, roleIndex: len(roles), originIndex: len(origins),
			})
		}
		roles = append(roles, row)
		origins = append(origins, origin)
	}
	if retainedCount == 0 || newCount == 0 {
		return PublicationBundle{}, fmt.Errorf("live composite requires a newly accepted role and a retained role")
	}
	orderCompositeFindings(findings)
	for _, input := range findings {
		finding := input.finding
		oldID, newID := finding.ID, input.compositeID
		finding.ID = newID
		finding.Evidence = slices.Clone(finding.Evidence)
		originalID := input.originID
		if !input.retained {
			originalID = newID
		}
		for j := range finding.Evidence {
			item := &finding.Evidence[j]
			data := []byte(item.Current.Quote)
			if input.retained {
				data = candidate.parent.Support["excerpts/"+artifactwire.EvidenceExcerptName(oldID, j+1)].Bytes()
			} else {
				item.Source.FindingID = newID
			}
			if len(data) == 0 || string(data) != item.Current.Quote {
				return PublicationBundle{}, fmt.Errorf("composite excerpt changed before normalization")
			}
			if err := put("excerpts/"+artifactwire.EvidenceExcerptName(newID, j+1), data); err != nil {
				return PublicationBundle{}, err
			}
		}
		payload, err := marshalCanonical(finding)
		if err != nil {
			return PublicationBundle{}, err
		}
		if err := put("excerpts/"+artifactwire.FindingName(newID), payload); err != nil {
			return PublicationBundle{}, err
		}
		role, origin := &roles[input.roleIndex], &origins[input.originIndex]
		role.ValidFindingIDs = append(role.ValidFindingIDs, newID)
		origin.FindingBindings = append(origin.FindingBindings, artifactwire.LiveFindingBinding{FindingID: newID, OriginFindingID: originalID})
		orderedFindings = append(orderedFindings, finding)
	}
	recovery := candidate.recovery
	recovery.Composition.Origins = origins
	recoveryData, err := coreapp.EncodeCompositeSelectiveRecovery(recovery)
	if err != nil {
		return PublicationBundle{}, err
	}
	if err := put(artifactwire.SelectiveRecoveryPath, recoveryData); err != nil {
		return PublicationBundle{}, err
	}
	recoveryRef, err := marshalCanonical(artifactwire.ArtifactIdentity{Path: artifactwire.SelectiveRecoveryPath, SHA256: coreapp.RecoveryDigest(recoveryData)})
	if err != nil {
		return PublicationBundle{}, err
	}
	copies = copies[:0]
	for _, artifact := range artifacts {
		copies = append(copies, artifact)
	}
	slices.SortFunc(copies, func(a, b ports.ImmutablePublicationArtifact) int {
		return strings.Compare(a.Path().String(), b.Path().String())
	})
	index, err := buildRunSupportIndexWithVersion(paths.supportIndex, copies, artifactwire.SupportIndexV6)
	if err != nil {
		return PublicationBundle{}, err
	}
	copies = append(copies, index)
	final.RoleOutcomes, final.Findings = roles, append([]finalFindingWire{}, orderedFindings...)
	final.SchemaVersion, final.Composition = artifactwire.CompositeReviewArtifactV3, &recovery.Composition
	final.RecoverySupport = recoveryRef
	final.Provenance.RecoverySourceComparison, err = marshalCanonical(artifactwire.RecoverySourceSummary{
		Basis: recovery.Source.Basis, WorkspaceChangeCount: recovery.Source.Count,
	})
	if err != nil {
		return PublicationBundle{}, err
	}
	pending.applyLiveCompositeAxes(&final, recovery.Policy, origins)
	finalRaw, err = marshalCanonical(final)
	if err != nil {
		return PublicationBundle{}, err
	}
	identity, err := ports.NewFinalReviewIdentity(id, paths.final, coreapp.RecoveryDigest(finalRaw))
	if err != nil {
		return PublicationBundle{}, err
	}
	finalArtifact, err := ports.NewFinalReviewArtifact(identity, finalRaw)
	if err != nil {
		return PublicationBundle{}, err
	}
	staged, err := immutableArtifact(paths.staged, finalRaw)
	if err != nil {
		return PublicationBundle{}, err
	}
	manifestRaw, err := pending.buildManifestBytesWithRoleReports(id, createdAt, epoch, paths, finalArtifact, edge, index, reports)
	if err != nil {
		return PublicationBundle{}, err
	}
	var manifest liveCompositeManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return PublicationBundle{}, err
	}
	manifestSchema := artifactwire.CompositeRunManifestV3Schema
	manifest.SchemaVersion, manifest.Composition = artifactwire.CompositeRunManifestV3, final.Composition
	if candidate.contextRefs != nil {
		refs := candidate.contextRefs.RawValues()
		manifestSchema, manifest.SchemaVersion, manifest.ContextRefs = artifactwire.CompositeRunManifestV4Schema, artifactwire.CompositeRunManifestV4, &refs
	}
	manifest.RecoverySupport = recoveryRef
	manifest.RecoveryJournal.ValidatedCandidateSHA256 = candidate.digest
	manifest.SelectedRoles, manifest.RequiredRoles = []string{}, []string{}
	for _, role := range roles {
		manifest.SelectedRoles = append(manifest.SelectedRoles, role.Role)
		if role.Required {
			manifest.RequiredRoles = append(manifest.RequiredRoles, role.Role)
		}
	}
	manifestRaw, err = marshalCanonical(manifest)
	if err != nil {
		return PublicationBundle{}, err
	}
	for uri, data := range map[string][]byte{artifactwire.CompositeReviewArtifactV3Schema: finalRaw, manifestSchema: manifestRaw} {
		schema, _ := ports.ParseAssetID(uri)
		if err := validator.Validate(ctx, schema, data); err != nil {
			return PublicationBundle{}, err
		}
	}
	root, _ := ports.NewAnchoredRoot("/")
	run, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		return PublicationBundle{}, err
	}
	if _, err := coreapp.ValidateLiveCompositeSupport(ctx, validator, run, finalRaw, manifestRaw, index.Bytes(), func(path string) ([]byte, error) {
		member, ok := artifacts[strings.TrimPrefix(path, prefix)]
		if !ok {
			return nil, fmt.Errorf("missing live composite support")
		}
		return member.Bytes(), nil
	}); err != nil {
		return PublicationBundle{}, err
	}
	return pending.sealPublication(epoch, paths, finalArtifact, staged, edge, manifestRaw, copies, candidate.digest)
}

type compositeFinding struct {
	finding                finalFindingWire
	primary                currentEvidenceWire
	originID, compositeID  string
	retained               bool
	roleIndex, originIndex int
}

func orderCompositeFindings(findings []compositeFinding) {
	for i := range findings {
		current := &findings[i]
		primary := slices.MinFunc(current.finding.Evidence, func(a, b findingEvidenceWire) int {
			return validation.CompareCurrentEvidenceLocations(claimLocation(a.Current), claimLocation(b.Current))
		})
		current.primary = primary.Current
	}
	slices.SortStableFunc(findings, compareCompositeFindings)
	for i := range findings {
		findings[i].compositeID = fmt.Sprintf("F%03d", i+1)
	}
}

func claimLocation(item currentEvidenceWire) validation.CurrentEvidenceLocation {
	return validation.CurrentEvidenceLocation{
		Path: item.Path, LineStart: item.LineStart, LineEnd: item.LineEnd,
		Side: validation.CurrentEvidenceSide(item.Side), Quote: item.Quote,
	}
}

func compareCompositeFindings(left, right compositeFinding) int {
	a, b := left.finding, right.finding
	aLocation, bLocation := left.primary, right.primary
	return cmp.Or(
		cmp.Compare(domain.Severity(b.Severity).Rank(), domain.Severity(a.Severity).Rank()),
		cmp.Compare(aLocation.Path, bLocation.Path),
		cmp.Compare(aLocation.LineStart, bLocation.LineStart),
		cmp.Compare(a.Role, b.Role),
		cmp.Compare(a.ProviderInstance, b.ProviderInstance),
		cmp.Compare(a.Title, b.Title),
		cmp.Compare(a.Fingerprint, b.Fingerprint),
		cmp.Compare(a.Confidence, b.Confidence),
		cmp.Compare(a.Lifecycle, b.Lifecycle),
		cmp.Compare(aLocation.Verification, bLocation.Verification),
		cmp.Compare(a.Description, b.Description),
		cmp.Compare(a.Recommendation, b.Recommendation),
	)
}

func acceptedLiveRole(role roleOutcomeWire) bool {
	return (role.Outcome == "completed" || role.Outcome == "degraded") && role.AttemptID != nil && role.ProviderInstance != nil
}

func compositeAttemptExtraction(attempts []manifestAttemptWire, id string) (bool, error) {
	for _, attempt := range attempts {
		if attempt.AttemptID == id {
			reportsOnly, ok := domain.ClassifySuccessfulAttemptExtraction(domain.ParseState(attempt.ParseState), domain.ValidationState(attempt.ValidationState))
			if ok && attempt.State == string(domain.AttemptSucceeded) {
				return reportsOnly, nil
			}
			break
		}
	}
	return false, fmt.Errorf("accepted role has no verified attempt extraction state")
}

func (candidate *PreparedCandidate) applyLiveCompositeAxes(final *liveCompositeFinal, policy artifactwire.RecoveryPolicy, origins []artifactwire.LiveCompositeRoleOrigin) {
	coverage := domain.CoverageComplete
	summaries := make([]domain.RoleResultSummary, 0, len(final.RoleOutcomes))
	byRole := make(map[string]bool, len(origins))
	for _, origin := range origins {
		byRole[origin.Role] = origin.ReportsOnly
	}
	for _, role := range final.RoleOutcomes {
		accepted := acceptedLiveRole(role)
		summaries = append(summaries, domain.RoleResultSummary{Role: domain.Role(role.Role), Selected: true, Required: role.Required, Valid: accepted, Degraded: role.Outcome == "degraded", ReportsOnly: byRole[role.Role]})
		if !accepted {
			coverage = domain.CoverageIncomplete
		}
		if role.Outcome == "degraded" && coverage == domain.CoverageComplete {
			coverage = domain.CoverageDegraded
		}
	}
	extraction := domain.ComputeStructuredExtractionStatus(summaries)
	content := domain.ContentNoFindings
	if extraction == domain.StructuredExtractionReportsOnly || extraction == domain.StructuredExtractionMixed {
		content = domain.ContentReportsOnly
	}
	for _, finding := range final.Findings {
		if domain.Severity(finding.Severity).Rank() >= candidate.threshold.Rank() {
			content = domain.ContentRequestChanges
			break
		}
		content = domain.ContentFindingsPresent
	}
	ci := domain.CIPass
	if content == domain.ContentRequestChanges && policy.CI.RequestChangesFails ||
		coverage == domain.CoverageDegraded && policy.CI.DegradedReviewFails ||
		coverage == domain.CoverageIncomplete && policy.CI.IncompleteReviewFails {
		ci = domain.CIFail
	}
	reasons := make([]string, 0, 2)
	if content == domain.ContentRequestChanges {
		reasons = append(reasons, "request_changes_threshold")
	}
	exit := domain.ExitCommittedPass
	if ci == domain.CIFail {
		exit = domain.ExitCommittedCIRejected
	}
	if coverage == domain.CoverageIncomplete {
		exit = domain.ExitIncompleteCoverage
		reasons = append(reasons, "required_role_incomplete")
	} else if coverage == domain.CoverageDegraded {
		reasons = append(reasons, "degraded_coverage")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "policy_evaluated")
	}
	final.ContentVerdict, final.CoverageStatus, final.CIDecision = string(content), string(coverage), string(ci)
	final.CIReasonCodes = reasons
	final.Limitations = publicationLimitationsForCoverage(coverage)
	candidate.axes.content, candidate.axes.coverage, candidate.axes.ci = content, coverage, ci
	candidate.axes.structuredExtraction = extraction
	final.StructuredExtractionStatus = string(extraction)
	candidate.runState, candidate.exitCode, candidate.reasons = domain.RunCompleted, int(exit), reasons
}
