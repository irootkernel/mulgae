//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type publicationArtifactWire artifactwire.ArtifactIdentity

type publicationEpochWire = artifactwire.PublicationEpoch

type publicationLineageWire = artifactwire.LineageEdge

type publicationManifestFacts struct {
	schemaVersion string
	sessionID     string
	runID         string
	finalReviewID string
	finalPath     string
	finalSHA256   string
	lineage       artifactwire.ImmutableLineage
	manifestPath  string
	epochPath     string
	exitCode      int
	committed     bool
}

func strictDecodePublicationJSON(document []byte, destination any) error {
	if len(document) == 0 {
		return errors.New("empty JSON document")
	}
	if err := rejectDuplicatePublicationJSONKeys(document); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	return requirePublicationJSONEOF(decoder)
}

func rejectDuplicatePublicationJSONKeys(document []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(document))
	if err := consumePublicationJSONValue(decoder); err != nil {
		return err
	}
	return requirePublicationJSONEOF(decoder)
}

func consumePublicationJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, objectOrArray := token.(json.Delim)
	if !objectOrArray {
		return nil
	}
	var closing json.Delim
	switch delimiter {
	case '{':
		closing = '}'
		seen := make(map[string]struct{})
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := consumePublicationJSONValue(decoder); err != nil {
				return err
			}
		}
	case '[':
		closing = ']'
		for decoder.More() {
			if err := consumePublicationJSONValue(decoder); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("invalid JSON delimiter %q", delimiter)
	}
	end, err := decoder.Token()
	if err != nil {
		return err
	}
	if end != closing {
		return errors.New("unbalanced JSON document")
	}
	return nil
}

func requirePublicationJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("trailing JSON value")
	}
	return err
}

func publicationJSONObject(document []byte) (map[string]json.RawMessage, error) {
	if err := rejectDuplicatePublicationJSONKeys(document); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	var object map[string]json.RawMessage
	if err := decoder.Decode(&object); err != nil {
		return nil, err
	}
	if err := requirePublicationJSONEOF(decoder); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("JSON object is required")
	}
	return object, nil
}

func requiredPublicationJSON[T any](object map[string]json.RawMessage, key string) (T, error) {
	var value T
	raw, exists := object[key]
	if !exists {
		return value, fmt.Errorf("missing JSON field %q", key)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("JSON field %q: %w", key, err)
	}
	if err := requirePublicationJSONEOF(decoder); err != nil {
		return value, fmt.Errorf("JSON field %q: %w", key, err)
	}
	return value, nil
}

type publicationFinalFacts struct {
	schemaVersion string
	sessionID     string
	runID         string
	reviewID      string
}

func parsePublicationFinalFacts(document []byte) (publicationFinalFacts, error) {
	object, err := publicationJSONObject(document)
	if err != nil {
		return publicationFinalFacts{}, err
	}
	schema, err := requiredPublicationJSON[string](object, "schema_version")
	if err != nil || (!artifactwire.LiveReviewFormat(schema) && schema != artifactwire.CompositeReviewArtifactV3) {
		return publicationFinalFacts{}, errors.New("invalid final review schema version")
	}
	sessionID, err := requiredPublicationJSON[string](object, "session_id")
	if err != nil {
		return publicationFinalFacts{}, err
	}
	runID, err := requiredPublicationJSON[string](object, "run_id")
	if err != nil {
		return publicationFinalFacts{}, err
	}
	reviewID, err := requiredPublicationJSON[string](object, "review_id")
	if err != nil {
		return publicationFinalFacts{}, err
	}
	if _, err := domain.ParseSessionID(sessionID); err != nil {
		return publicationFinalFacts{}, err
	}
	if _, err := domain.ParseRunID(runID); err != nil {
		return publicationFinalFacts{}, err
	}
	if _, err := domain.ParseReviewID(reviewID); err != nil {
		return publicationFinalFacts{}, err
	}
	return publicationFinalFacts{schemaVersion: schema, sessionID: sessionID, runID: runID, reviewID: reviewID}, nil
}

func parsePublicationManifestFacts(document []byte) (publicationManifestFacts, error) {
	object, err := publicationJSONObject(document)
	if err != nil {
		return publicationManifestFacts{}, err
	}
	schema, err := requiredPublicationJSON[string](object, "schema_version")
	if err != nil || (!artifactwire.LiveManifestFormat(schema) && !artifactwire.CompositeManifestFormat(schema)) {
		return publicationManifestFacts{}, errors.New("invalid manifest schema version")
	}
	sessionID, err := requiredPublicationJSON[string](object, "session_id")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	runID, err := requiredPublicationJSON[string](object, "run_id")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	publicationStatus, err := requiredPublicationJSON[string](object, "publication_status")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	durableClass, err := requiredPublicationJSON[string](object, "durable_observation_class")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	derivedStatus, err := requiredPublicationJSON[string](object, "derived_publication_status")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	authority, err := requiredPublicationJSON[string](object, "publication_authority")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	finalReview, err := requiredPublicationJSON[struct {
		ReviewID string `json:"review_id"`
		Path     string `json:"path"`
		SHA256   string `json:"sha256"`
	}](object, "final_review")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	lineage, err := requiredPublicationJSON[artifactwire.ImmutableLineage](object, "immutable_lineage")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	composite, err := requiredPublicationJSON[struct {
		Manifest struct {
			Path string `json:"path"`
		} `json:"manifest"`
		LineageEdge publicationArtifactWire `json:"lineage_edge"`
		Epoch       struct {
			Path string `json:"path"`
		} `json:"epoch"`
	}](object, "composite_identity")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	exitCode, err := requiredPublicationJSON[int](object, "exit_code")
	if err != nil {
		return publicationManifestFacts{}, err
	}
	if _, err := domain.ParseSessionID(sessionID); err != nil {
		return publicationManifestFacts{}, err
	}
	if _, err := domain.ParseRunID(runID); err != nil {
		return publicationManifestFacts{}, err
	}
	if _, err := domain.ParseReviewID(finalReview.ReviewID); err != nil {
		return publicationManifestFacts{}, err
	}
	if !validPublicationSHA256(finalReview.SHA256) || !validPublicationSHA256(lineage.LineageEdgeSHA256) ||
		composite.LineageEdge.Path != lineage.LineageEdgePath || composite.LineageEdge.SHA256 != lineage.LineageEdgeSHA256 {
		return publicationManifestFacts{}, errors.New("manifest artifact identities are invalid")
	}
	committed := publicationStatus == string(domain.PublicationCommitted) &&
		durableClass == string(domain.DurableObservationP2Committed) &&
		derivedStatus == string(domain.PublicationCommitted) &&
		authority == string(domain.PublicationAuthorityP2)
	return publicationManifestFacts{
		schemaVersion: schema,
		sessionID:     sessionID,
		runID:         runID,
		finalReviewID: finalReview.ReviewID,
		finalPath:     finalReview.Path,
		finalSHA256:   finalReview.SHA256,
		lineage:       lineage,
		manifestPath:  composite.Manifest.Path,
		epochPath:     composite.Epoch.Path,
		exitCode:      exitCode,
		committed:     committed,
	}, nil
}

func marshalCanonicalPublicationJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return append([]byte(nil), buffer.Bytes()...), nil
}

func synthesizeCommittedLineageAndEpoch(
	run ports.PublicationRun,
	facts publicationManifestFacts,
	manifestSHA256 string,
) (
	ports.ImmutablePublicationArtifact,
	ports.PublicationEpoch,
	domain.ReviewID,
	ports.SafeRelativePath,
	domain.OperationalExitCode,
	error,
) {
	if !facts.committed || facts.sessionID != run.SessionID().String() || facts.runID != run.RunID().String() {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("invalid committed manifest")
	}
	reviewID, err := domain.ParseReviewID(facts.finalReviewID)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	finalPath, err := ports.NewSafeRelativePath(facts.finalPath)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	expectedFinalPath := mustPublicationSafePath(artifactwire.FinalPath(run.SessionID().String(), run.RunID().String(), reviewID.String()))
	if finalPath != expectedFinalPath {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("final path is not canonical")
	}
	manifestPath, err := ports.NewSafeRelativePath(facts.manifestPath)
	if err != nil || manifestPath != publicationManifestPath(run) {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("manifest path is not canonical")
	}
	lineagePath, err := ports.NewSafeRelativePath(facts.lineage.LineageEdgePath)
	if err != nil || lineagePath != mustPublicationSafePath(artifactwire.LineageEdgePath(reviewID.String())) {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("lineage edge path is not canonical")
	}
	epochPath, err := ports.NewSafeRelativePath(facts.epochPath)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	storeEpoch, err := parsePublicationEpochFilename(safeBasename(epochPath))
	if err != nil || epochPath != mustPublicationSafePath(artifactwire.EpochPath(storeEpoch)) {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("epoch path is not canonical")
	}
	normalExit := domain.OperationalExitCode(facts.exitCode)
	if normalExit != domain.ExitCommittedPass &&
		normalExit != domain.ExitCommittedCIRejected &&
		normalExit != domain.ExitIncompleteCoverage {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("invalid committed exit")
	}

	edgeWire := artifactwire.LineageEdge{
		SchemaVersion: artifactwire.LineageEdgeV1,
		EdgeID:        "e_" + reviewID.String(),
		Child: artifactwire.LineageChild{
			SessionID: facts.sessionID,
			RunID:     facts.runID,
			ReviewID:  reviewID.String(),
		},
		ParentRunID:                  facts.lineage.ParentRunID,
		SourceRunID:                  facts.lineage.SourceRunID,
		SourceReviewID:               facts.lineage.SourceReviewID,
		SourceRecoveryManifestSHA256: facts.lineage.SourceRecoveryManifestSHA256,
		SourceKind:                   facts.lineage.SourceKind,
		SourceAttemptID:              facts.lineage.SourceAttemptID,
		SourceFindingRef:             facts.lineage.SourceFindingRef,
		ReplayMode:                   facts.lineage.ReplayMode,
	}
	edgeBytes, err := marshalCanonicalPublicationJSON(edgeWire)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	if publicationSHA256(edgeBytes) != facts.lineage.LineageEdgeSHA256 {
		compactEdgeBytes, compactErr := json.Marshal(edgeWire)
		if compactErr != nil || publicationSHA256(compactEdgeBytes) != facts.lineage.LineageEdgeSHA256 {
			return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, errors.New("manifest lineage edge digest does not match immutable_lineage")
		}
		edgeBytes = compactEdgeBytes
	}
	if _, err := parsePublicationLineage(edgeBytes); err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	edgeArtifact, err := ports.NewImmutablePublicationArtifact(lineagePath, facts.lineage.LineageEdgeSHA256, edgeBytes)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}

	epochWire := artifactwire.PublicationEpoch{
		SchemaVersion: artifactwire.PublicationEpochV1,
		StoreEpoch:    storeEpoch,
		Manifest:      artifactwire.ArtifactIdentity{Path: manifestPath.String(), SHA256: manifestSHA256},
		LineageEdge:   artifactwire.ArtifactIdentity{Path: lineagePath.String(), SHA256: edgeArtifact.SHA256()},
		FinalReview:   artifactwire.ArtifactIdentity{Path: finalPath.String(), SHA256: facts.finalSHA256},
	}
	epochBytes, err := marshalCanonicalPublicationJSON(epochWire)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	epochArtifact, err := ports.NewImmutablePublicationArtifact(epochPath, publicationSHA256(epochBytes), epochBytes)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	epochValue, err := ports.NewPublicationEpoch(storeEpoch, epochArtifact)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, ports.PublicationEpoch{}, domain.ReviewID{}, ports.SafeRelativePath{}, 0, err
	}
	return edgeArtifact, epochValue, reviewID, finalPath, normalExit, nil
}

func parsePublicationLineage(document []byte) (publicationLineageWire, error) {
	var wire publicationLineageWire
	if err := strictDecodePublicationJSON(document, &wire); err != nil {
		return publicationLineageWire{}, err
	}
	if wire.SchemaVersion != artifactwire.LineageEdgeV1 || wire.EdgeID == "" ||
		wire.Child.SessionID == "" || wire.Child.RunID == "" || wire.Child.ReviewID == "" ||
		wire.SourceRecoveryManifestSHA256 != nil || wire.SourceKind != "" {
		return publicationLineageWire{}, errors.New("invalid lineage edge")
	}
	if _, err := domain.ParseSessionID(wire.Child.SessionID); err != nil {
		return publicationLineageWire{}, err
	}
	if _, err := domain.ParseRunID(wire.Child.RunID); err != nil {
		return publicationLineageWire{}, err
	}
	if _, err := domain.ParseReviewID(wire.Child.ReviewID); err != nil {
		return publicationLineageWire{}, err
	}
	return wire, nil
}

func parsePublicationEpoch(document []byte) (publicationEpochWire, error) {
	var wire publicationEpochWire
	if err := strictDecodePublicationJSON(document, &wire); err != nil {
		return publicationEpochWire{}, err
	}
	if wire.SchemaVersion != artifactwire.PublicationEpochV1 || wire.StoreEpoch == 0 ||
		!validPublicationSHA256(wire.Manifest.SHA256) || !validPublicationSHA256(wire.LineageEdge.SHA256) || !validPublicationSHA256(wire.FinalReview.SHA256) {
		return publicationEpochWire{}, errors.New("invalid epoch record")
	}
	for _, artifact := range []artifactwire.ArtifactIdentity{wire.Manifest, wire.LineageEdge, wire.FinalReview} {
		if _, err := ports.NewSafeRelativePath(artifact.Path); err != nil {
			return publicationEpochWire{}, err
		}
	}
	return wire, nil
}

func validatePublicationQualificationBindings(version string, final, manifest []byte) error {
	if !artifactwire.ReviewHasQualificationBlocks(version) {
		return nil
	}
	var review struct {
		RoleOutcomes []artifactwire.RoleOutcome `json:"role_outcomes"`
		Target       struct {
			LiveSource *struct {
				BinaryEvidence []json.RawMessage `json:"binary_evidence"`
			} `json:"live_source"`
		} `json:"target"`
		Provenance struct {
			LiveProduction *artifactwire.LiveProductionProvenance `json:"live_production"`
		} `json:"provenance"`
	}
	var roster struct {
		SelectedRoles []string                           `json:"selected_roles"`
		RequiredRoles []string                           `json:"required_roles"`
		Blocks        *[]artifactwire.QualificationBlock `json:"qualification_blocks"`
		Attempts      []artifactwire.ManifestAttempt     `json:"attempts"`
	}
	if err := json.Unmarshal(final, &review); err != nil {
		return err
	}
	if err := json.Unmarshal(manifest, &roster); err != nil {
		return err
	}
	if err := coreapp.ValidatePublicationRoleRoster(review.RoleOutcomes, roster.SelectedRoles, roster.RequiredRoles); err != nil {
		return err
	}
	binaryCount := 0
	if review.Target.LiveSource != nil {
		binaryCount = len(review.Target.LiveSource.BinaryEvidence)
	}
	return coreapp.ValidateQualificationBindings(version, review.RoleOutcomes, roster.Blocks, roster.Attempts, review.Provenance.LiveProduction, binaryCount)
}
