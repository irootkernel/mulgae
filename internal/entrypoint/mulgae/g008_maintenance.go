package mulgae

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	appexport "github.com/irootkernel/mulgae/internal/app/export"
	appquery "github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const maintenanceExportMaxBytes int64 = 8 << 20

// NewRedactedExportService composes offline export from verified P2 query reads
// and a paired secure export installer. It deliberately accepts no provider or
// runtime authority.
func NewRedactedExportService(
	queries *appquery.Service,
	installer appexport.ExportInstaller,
	clock ports.Clock,
	requestIDs RequestIDGenerator,
) (RedactedExportService, error) {
	if nilApplicationDependency(queries) || nilApplicationDependency(installer) || nilApplicationDependency(clock) || nilApplicationDependency(requestIDs) {
		return nil, fmt.Errorf("redacted export service: nil dependency")
	}
	return &redactedExportAdapter{queries: queries, installer: installer, clock: clock, requestIDs: requestIDs}, nil
}

type redactedExportAdapter struct {
	queries    *appquery.Service
	installer  appexport.ExportInstaller
	clock      ports.Clock
	requestIDs RequestIDGenerator
}

func (adapter *redactedExportAdapter) ExportRedactedRun(ctx context.Context, request RedactedExportRequest) (RedactedExportResult, error) {
	if adapter == nil || adapter.queries == nil || adapter.installer == nil || adapter.clock == nil || adapter.requestIDs == nil {
		return RedactedExportResult{}, fmt.Errorf("redacted export service: uninitialized")
	}
	if ctx == nil {
		return RedactedExportResult{}, context.Canceled
	}
	if !request.ProjectRoot.Valid() || !request.ArtifactRoot.Valid() {
		return RedactedExportResult{}, fmt.Errorf("redacted export service: invalid project or artifact root")
	}
	runID, err := domain.ParseRunID(request.RunID)
	if err != nil {
		return RedactedExportResult{}, err
	}
	bundlePath, err := ports.NewSafeRelativePath(request.OutputPath)
	if err != nil {
		return RedactedExportResult{}, err
	}
	manifestPath, err := exportManifestSidecar(bundlePath)
	if err != nil {
		return RedactedExportResult{}, err
	}
	run, err := adapter.queries.ResolveRun(ctx, request.ArtifactRoot, runID)
	if err != nil {
		return RedactedExportResult{}, err
	}
	committed, err := adapter.queries.ReadCommitted(ctx, run)
	if err != nil {
		return RedactedExportResult{}, err
	}
	now := adapter.clock.Now()
	requestID, err := adapter.requestIDs.NewRequestID(now)
	if err != nil {
		return RedactedExportResult{}, fmt.Errorf("redacted export service: export identity: %w", err)
	}
	if !strings.HasPrefix(requestID, "i_") {
		return RedactedExportResult{}, fmt.Errorf("redacted export service: invalid export identity")
	}
	service, err := appexport.NewService(p2ExportProjectionReader{committed: committed, queries: adapter.queries, run: run}, adapter.installer, maintenanceExportMaxBytes)
	if err != nil {
		return RedactedExportResult{}, err
	}
	result, err := service.ExportRedactedRun(ctx, appexport.ExportRequest{
		Source:          appexport.ExportSource{SessionID: committed.SessionID().String(), RunID: committed.RunID().String(), ReviewID: committed.ReviewID().String()},
		DestinationRoot: request.ProjectRoot, StoreRoot: request.ArtifactRoot, BundlePath: bundlePath, ManifestPath: manifestPath,
		ExportID: "x_" + strings.TrimPrefix(requestID, "i_"), CreatedAt: now,
	})
	if err != nil {
		return RedactedExportResult{}, err
	}
	return RedactedExportResult{
		ExportManifestURI: result.ManifestReceipt.Destination().String(),
		BundleURI:         result.BundleReceipt.Destination().String(),
		Redacted:          true,
	}, nil
}

// exportManifestSidecar derives the sidecar solely from the validated bundle path.
func exportManifestSidecar(bundle ports.SafeRelativePath) (ports.SafeRelativePath, error) {
	value := bundle.String()
	extension := path.Ext(value)
	if extension != "" {
		value = strings.TrimSuffix(value, extension)
	}
	return ports.NewSafeRelativePath(value + ".manifest.json")
}

type p2ExportProjectionReader struct {
	committed appquery.CommittedReview
	queries   *appquery.Service
	run       ports.PublicationRun
}

func (reader p2ExportProjectionReader) ReadCommittedProjection(ctx context.Context, source appexport.ExportSource) (appexport.VerifiedSourceProjection, error) {
	committed := reader.committed
	if source.SessionID != committed.SessionID().String() || source.RunID != committed.RunID().String() || source.ReviewID != committed.ReviewID().String() {
		return appexport.VerifiedSourceProjection{}, fmt.Errorf("P2 export source identity mismatch")
	}
	findings := committed.Findings()
	var finalVersion, manifestVersion struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(committed.FinalBytes(), &finalVersion); err != nil {
		return appexport.VerifiedSourceProjection{}, err
	}
	if err := json.Unmarshal(committed.ManifestBytes(), &manifestVersion); err != nil {
		return appexport.VerifiedSourceProjection{}, err
	}
	reviewSchema, manifestSchema := finalVersion.SchemaVersion, manifestVersion.SchemaVersion
	liveComposite := artifactwire.LiveCompositePair(reviewSchema, manifestSchema)
	var compositeReceipt string
	var origins map[string]artifactwire.LiveCompositeRoleOrigin
	if liveComposite {
		if reader.queries == nil || !reader.run.Valid() {
			return appexport.VerifiedSourceProjection{}, fmt.Errorf("verified composite reader is unavailable")
		}
		receipt, err := reader.queries.LiveCompositeReceipt(ctx, reader.run, committed.FinalSHA256())
		if err != nil {
			return appexport.VerifiedSourceProjection{}, err
		}
		compositeReceipt, origins = receipt.String(), committed.LiveFindingOrigins()
	}
	projection := appexport.VerifiedSourceProjection{
		SessionID: committed.SessionID().String(), RunID: committed.RunID().String(), ReviewID: committed.ReviewID().String(),
		RunManifest:     appexport.ImmutableArtifactRef{ArtifactPath: committed.ManifestPath().String(), SHA256: committed.ManifestSHA256()},
		ReviewArtifact:  appexport.ImmutableArtifactRef{ArtifactPath: committed.FinalPath().String(), SHA256: committed.FinalSHA256()},
		SchemaVersions:  []string{manifestSchema, reviewSchema},
		Review:          appexport.Review{SchemaVersion: reviewSchema, ContentVerdict: string(committed.ContentVerdict()), CoverageStatus: string(committed.CoverageStatus())},
		Run:             appexport.Run{SchemaVersion: manifestSchema, State: string(committed.RunState())},
		Redaction:       appexport.RedactionManifest{Policy: "allowlisted-p2-projection", Dropped: []string{"raw_provider_output", "runtime_diagnostics", "target_bytes", "environment", "host_paths"}},
		SourceIdentity:  appexport.SourceIdentity{SessionID: committed.SessionID().String(), RunID: committed.RunID().String(), ReviewID: committed.ReviewID().String(), SourceTargetSHA256: committed.TargetSHA256()},
		CurrentIdentity: appexport.CurrentIdentity{TargetSHA256: committed.TargetSHA256()},
	}
	if live, ok := committed.LiveSource(); ok {
		projection.LiveSource = &live
		projection.SourceIdentity.SourceIdentitySHA256 = live.Identity.SHA256()
		projection.CurrentIdentity.SourceIdentitySHA256 = live.Identity.SHA256()
		for _, image := range live.BinaryEvidence {
			if reader.queries == nil || !reader.run.Valid() {
				return appexport.VerifiedSourceProjection{}, fmt.Errorf("verified source image reader is unavailable")
			}
			var artifact ports.ImmutablePublicationArtifact
			var err error
			if liveComposite {
				artifact, err = reader.queries.ReadCompositeSourceImageArtifact(ctx, reader.run, committed.FinalSHA256(), live.Identity.SHA256(), image.Side, image.Path, image.ObservationSHA256, image.SHA256)
			} else {
				artifact, err = reader.queries.ReadSourceImageArtifact(ctx, reader.run, committed.FinalSHA256(), live.Identity.SHA256(), image.Side, image.Path)
			}
			if err != nil {
				return appexport.VerifiedSourceProjection{}, err
			}
			projection.BinaryEvidence = append(projection.BinaryEvidence, appexport.BinaryEvidence{
				Side: image.Side, Path: image.Path, SHA256: image.SHA256, MediaType: image.MediaType,
				ObservationSHA256: image.ObservationSHA256, Bytes: artifact.Bytes(),
			})
		}
	}
	for _, finding := range findings {
		row := appexport.Finding{ID: finding.ID(), Fingerprint: finding.Fingerprint(), Role: string(finding.Role()), Severity: string(finding.Severity()), Title: finding.Title(), Description: finding.Description(), Recommendation: finding.Recommendation(), Confidence: string(finding.Confidence()), Lifecycle: string(finding.Lifecycle())}
		if liveComposite {
			origin, ok := origins[finding.ID()]
			if !ok || origin.Role != row.Role || len(origin.FindingBindings) != 1 {
				return appexport.VerifiedSourceProjection{}, fmt.Errorf("verified composite finding origin is unavailable")
			}
			receipt := compositeReceipt
			if origin.PublicationReceipt != nil {
				receipt = *origin.PublicationReceipt
			}
			row.Origin = &appexport.FindingOrigin{
				SessionID: origin.SessionID, RunID: origin.RunID, ReviewID: origin.ReviewID,
				FindingID: origin.FindingBindings[0].OriginFindingID, SourceSHA256: origin.SourceIdentitySHA256, PublicationReceipt: receipt,
			}
		}
		projection.Findings = append(projection.Findings, row)
		if committed.RunType() == domain.RunTypeComposite && !liveComposite {
			continue
		}
		for _, evidence := range finding.Evidence() {
			item := appexport.Evidence{FindingID: finding.ID(), SourceSessionID: evidence.SourceSessionID().String(), SourceRunID: evidence.SourceRunID().String(), SourceReviewID: evidence.SourceReviewID().String(), SourceFindingID: evidence.SourceFindingID(), SourceTargetSHA256: evidence.SourceTargetSHA256(), SourceExcerptSHA256: evidence.SourceExcerptSHA256(), TargetSHA256: evidence.TargetSHA256(), CurrentExcerptSHA256: evidence.CurrentExcerptSHA256(), Path: evidence.Path().String(), Side: string(evidence.Side()), LineStart: evidence.LineStart(), LineEnd: evidence.LineEnd(), Verification: string(evidence.Verification())}
			item.SourceIdentitySHA256 = evidence.SourceIdentitySHA256()
			if row.Origin != nil {
				item.SourcePublicationReceipt = row.Origin.PublicationReceipt
			}
			projection.Evidence = append(projection.Evidence, item)
			if projection.SourceIdentity.FindingID == "" {
				projection.SourceIdentity = appexport.SourceIdentity{SessionID: item.SourceSessionID, RunID: item.SourceRunID, ReviewID: item.SourceReviewID, FindingID: item.SourceFindingID, SourceTargetSHA256: item.SourceTargetSHA256, SourceExcerptSHA256: item.SourceExcerptSHA256}
				projection.SourceIdentity.SourceIdentitySHA256 = item.SourceIdentitySHA256
				if !liveComposite {
					projection.CurrentIdentity = appexport.CurrentIdentity{TargetSHA256: item.TargetSHA256, SourceIdentitySHA256: item.SourceIdentitySHA256, CurrentExcerptSHA256: item.CurrentExcerptSHA256, Path: item.Path, Side: item.Side, LineStart: item.LineStart, LineEnd: item.LineEnd, Verification: item.Verification}
				}
			}
		}
	}
	if projection.SourceIdentity.FindingID == "" {
		if outcome, ok := committed.FollowupOutcome(); ok {
			evidence := outcome.Evidence()
			if len(evidence) > 0 {
				item := evidence[0]
				projection.SourceIdentity = appexport.SourceIdentity{
					SessionID:          item.SourceSessionID().String(),
					RunID:              item.SourceRunID().String(),
					ReviewID:           item.SourceReviewID().String(),
					SourceTargetSHA256: item.SourceTargetSHA256(),
				}
				projection.CurrentIdentity = appexport.CurrentIdentity{
					TargetSHA256:         item.TargetSHA256(),
					CurrentExcerptSHA256: item.CurrentExcerptSHA256(),
					Path:                 item.Path().String(),
					Side:                 string(item.Side()),
					LineStart:            item.LineStart(),
					LineEnd:              item.LineEnd(),
					Verification:         string(item.Verification()),
				}
			}
		}
	}
	return projection, nil
}
