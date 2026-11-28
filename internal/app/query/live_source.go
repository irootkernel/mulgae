package query

import (
	"bytes"
	"context"
	"fmt"
	"reflect"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// ErrSourceReplayUnavailable is explicit absence of retained source/replay
// authority. Stored observations remain readable through their P2 receipt.
const ErrSourceReplayUnavailable ReadContractError = "source_replay_unavailable"

// ReadSourceImageArtifact returns the complete retained raster for an offline
// export bound to an exact final identity. It does not read the original path.
func (service *Service) ReadSourceImageArtifact(ctx context.Context, run ports.PublicationRun, finalSHA256, sourceSHA256, side, path string) (ports.ImmutablePublicationArtifact, error) {
	return service.readSourceImageArtifact(ctx, run, finalSHA256, sourceSHA256, side, path, "", "")
}

// ReadCompositeSourceImageArtifact verifies the source observation
// and selected raster digest along with the child snapshot.
func (service *Service) ReadCompositeSourceImageArtifact(ctx context.Context, run ports.PublicationRun, finalSHA256, sourceSHA256, side, path, observation, digest string) (ports.ImmutablePublicationArtifact, error) {
	if !validSHA256(observation) || !validSHA256(digest) {
		return ports.ImmutablePublicationArtifact{}, ErrPublicationReceiptMismatch
	}
	return service.readSourceImageArtifact(ctx, run, finalSHA256, sourceSHA256, side, path, observation, digest)
}

func (service *Service) readSourceImageArtifact(ctx context.Context, run ports.PublicationRun, finalSHA256, sourceSHA256, side, path, observation, digest string) (ports.ImmutablePublicationArtifact, error) {
	context := service.newReadContext()
	node, err := context.readCommitted(ctx, run, "query.read_source_image")
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	review := node.review
	if review.liveSource == nil || review.FinalSHA256() != finalSHA256 {
		return ports.ImmutablePublicationArtifact{}, ErrPublicationReceiptMismatch
	}
	if review.SourceIdentitySHA256() != sourceSHA256 || observation != "" && review.liveComposition == nil {
		return ports.ImmutablePublicationArtifact{}, ErrPublicationReceiptMismatch
	}
	if _, err := context.supportIndex(ctx, node, node.review); err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	image, err := selectSourceImage(review.liveSource.BinaryEvidence, side, path, observation, digest)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	artifactPath, _ := ports.NewSafeRelativePath(image.ArtifactPath)
	artifact, err := context.indexedArtifact(ctx, node, artifactPath)
	if err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	if err := context.finish(ctx); err != nil {
		return ports.ImmutablePublicationArtifact{}, err
	}
	return artifact, nil
}

func selectSourceImage(images []evidence.LiveBinaryObservation, side, path, observation, digest string) (evidence.LiveBinaryObservation, error) {
	var selected evidence.LiveBinaryObservation
	for _, image := range images {
		if image.Side != side || image.Path != path || observation != "" && image.ObservationSHA256 != observation || digest != "" && image.SHA256 != digest {
			continue
		}
		if selected.SHA256 != "" && selected.SHA256 != image.SHA256 {
			return evidence.LiveBinaryObservation{}, ErrCursorMismatch
		}
		selected = image
	}
	if selected.SHA256 == "" {
		return evidence.LiveBinaryObservation{}, typedFailure("query.read_source_image", domain.FailureArtifact, "source image is unavailable", nil)
	}
	return selected, nil
}

func validateLiveQueryTarget(final finalDTO) (evidence.LiveSourceRead, error) {
	value, err := evidence.ValidateLiveSourceMetadata(final.Target.LiveSource)
	if err != nil {
		return evidence.LiveSourceRead{}, err
	}
	identity := value.Identity
	isLiveComposite := final.SchemaVersion == artifactwire.CompositeReviewArtifactV3 && final.RunType == string(domain.RunTypeComposite)
	if !isLiveComposite && (!artifactwire.LiveReviewFormat(final.SchemaVersion) || final.RunType != string(domain.RunTypeReview)) || final.Target.ContentSHA256 != "" || final.Target.ManifestPath != "source/source.json" ||
		!optionalObjectIDMatches(final.Target.BaseOID, identity.Target().Base().String()) || !optionalObjectIDMatches(final.Target.HeadOID, identity.Target().Head().String()) || final.Provenance.Production != nil || final.Provenance.LiveProduction == nil || final.FollowupOutcome != nil {
		return evidence.LiveSourceRead{}, fmt.Errorf("live source final contains mixed authority")
	}
	production := final.Provenance.LiveProduction
	if production.BuildProduct != "mulgae" || !validBoundedText(production.BuildVersion, 128) || !validBoundedText(production.BuildCommit, 128) || production.BuildVersion != final.Mulgae.Version || final.Mulgae.Commit == nil || production.BuildCommit != *final.Mulgae.Commit ||
		production.SourceIdentitySHA256 != identity.SHA256() || !validReceiptID(production.SourceTerminalReceipt) || value.NoChange != (len(production.Providers) == 0) || production.ObjectivePresent != (production.ObjectiveSHA256 != nil) || production.ObjectivePresent && !validSHA256(*production.ObjectiveSHA256) {
		return evidence.LiveSourceRead{}, fmt.Errorf("live source provenance is inconsistent")
	}
	for i, provider := range production.Providers {
		if !validProductionProvider(provider) || i > 0 && provider.Family+"\x00"+provider.Instance <= production.Providers[i-1].Family+"\x00"+production.Providers[i-1].Instance {
			return evidence.LiveSourceRead{}, fmt.Errorf("live source provider provenance is invalid")
		}
	}
	for _, role := range final.RoleOutcomes {
		if value.NoChange && (len(role.Limitations) != 1 || role.Limitations[0] != evidence.LiveNoChangeLimitation) {
			return evidence.LiveSourceRead{}, fmt.Errorf("live no-change role limitations are inconsistent")
		}
	}
	return value, nil
}

func validateLivePublicationBinding(final finalDTO, manifest manifestDTO) (evidence.LiveSourceRead, error) {
	if !artifactwire.LiveOrdinaryPair(final.SchemaVersion, manifest.SchemaVersion) && !(final.SchemaVersion == artifactwire.CompositeReviewArtifactV3 && manifest.SchemaVersion == artifactwire.CompositeRunManifestV3) {
		return evidence.LiveSourceRead{}, fmt.Errorf("schema version does not match committed contract")
	}
	if err := validateRequirementsBinding(final, manifest); err != nil {
		return evidence.LiveSourceRead{}, err
	}
	value, err := validateLiveQueryTarget(final)
	if err != nil {
		return evidence.LiveSourceRead{}, err
	}
	if final.Target.ContentSHA256 != "" || manifest.Target.ContentSHA256 != "" || manifest.Target.SourceIdentitySHA256 != value.Identity.SHA256() || manifest.CompositeIdentity.SupportIndex == nil || final.FollowupOutcome != nil || manifest.FollowupOutcome != nil {
		return evidence.LiveSourceRead{}, fmt.Errorf("live source target or support binding is invalid")
	}
	for _, role := range final.RoleOutcomes {
		if value.NoChange != (role.Outcome == "not_applicable") {
			return evidence.LiveSourceRead{}, fmt.Errorf("live selection and role outcomes disagree")
		}
	}
	if value.NoChange && (len(final.Findings) != 0 || len(manifest.Attempts) != 0 || len(manifest.Failures) != 0 || len(manifest.RoleReports) != 0) {
		return evidence.LiveSourceRead{}, fmt.Errorf("live no-change publication contains provider work")
	}
	return value, nil
}

func optionalObjectIDMatches(value *string, expected string) bool {
	if expected == "" {
		return value == nil
	}
	return value != nil && *value == expected
}

func verifyLiveReadSupport(run ports.PublicationRun, review CommittedReview, artifacts map[string]ports.ImmutablePublicationArtifact) error {
	final, err := decodeFinalDTO(review.FinalBytes())
	if err != nil {
		return err
	}
	verify := evidence.VerifyLiveSourceArtifacts
	if review.liveComposition != nil {
		verify = evidence.VerifyCompositeLiveSourceArtifacts
	}
	if err := verify(final.Target.LiveSource, run.SessionID(), run.RunID(), artifacts); err != nil {
		return err
	}
	expected := make(map[string]struct{})
	images := make(map[string]bool)
	for _, image := range review.liveSource.BinaryEvidence {
		images[image.OrderKey()] = true
	}
	for _, finding := range final.Findings {
		metadataPath := artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), "excerpts/"+artifactwire.FindingName(finding.ID))
		metadata, ok := artifacts[metadataPath]
		var stored finalFindingDTO
		if !ok || decodeStrictDTO(metadata.Bytes(), &stored) != nil || !reflect.DeepEqual(stored, finding) {
			return fmt.Errorf("live source normalized finding is absent or rebound")
		}
		expected[metadataPath] = struct{}{}
		for index, item := range finding.Evidence {
			path, err := excerptArtifactPath(run, finding.ID, index+1)
			if err != nil {
				return err
			}
			artifact, ok := artifacts[path.String()]
			if !ok || !bytes.Equal(artifact.Bytes(), []byte(item.Current.Quote)) {
				return fmt.Errorf("live source excerpt is absent or rebound")
			}
			if item.Visual != nil {
				image := evidence.LiveBinaryObservation{Side: item.Current.Side, Path: item.Visual.Path, SHA256: item.Visual.SHA256}
				if origin, ok := review.LiveRoleOrigin(domain.Role(finding.Role)); ok {
					image.ObservationSHA256 = origin.ObservationSHA256
				}
				if !images[image.OrderKey()] {
					return fmt.Errorf("live source visual lacks retained binary")
				}
			}
			expected[path.String()] = struct{}{}
		}
	}
	for name, artifact := range artifacts {
		kind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), artifact.Path())
		if err != nil {
			return err
		}
		if kind == ports.RunSupportArtifactExcerpt {
			if _, ok := expected[name]; !ok {
				return fmt.Errorf("live source support contains an unbound excerpt")
			}
		}
	}
	return nil
}
