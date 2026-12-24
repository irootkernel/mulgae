//go:build darwin && arm64

package filesystem

import (
	"context"
	"encoding/json"
	"fmt"
	"math"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/ports"
)

func ordinarySupportReadLimit(kind ports.RunSupportArtifactKind) int64 {
	if kind.IsVariableSized() {
		return math.MaxInt64 - 1
	}
	return publicationMaximumReadBytes
}

// validateOrdinaryRecovery checks the manifest-bound index before commit or
// adoption, and when observing immutable files without adopting them.
func validateLiveCompositeLineage(version string, final []byte, edge artifactwire.LineageEdge) error {
	if version != artifactwire.CompositeReviewArtifactV3 {
		return nil
	}
	var document struct {
		Composition artifactwire.LiveComposition `json:"live_composition"`
	}
	if err := json.Unmarshal(final, &document); err != nil {
		return err
	}
	return coreapp.ValidateLiveCompositeLineage(document.Composition.Parent, edge)
}

func (store *PublicationStore) validateLiveRecovery(ctx context.Context, run ports.PublicationRun, version string, manifest, final []byte) error {
	composite := version == artifactwire.CompositeReviewArtifactV3
	if !artifactwire.LiveReviewFormat(version) && !composite {
		return nil
	}
	indexPath := artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.SupportIndexPath)
	read := func(name string) ([]byte, error) {
		path, err := ports.NewSafeRelativePath(name)
		if err != nil {
			return nil, err
		}
		kind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), path)
		if err != nil {
			return nil, err
		}
		limit := ordinarySupportReadLimit(kind)
		if composite && kind == ports.RunSupportArtifactRoleReport {
			limit = math.MaxInt64 - 1
		}
		file, err := readPublicationFile(run.Root(), path, limit)
		return file.bytes, err
	}
	index, err := read(indexPath)
	if err != nil {
		return publicationRecoveryFailure("ordinary_recovery_index_invalid", err)
	}
	if composite {
		if _, err := coreapp.ValidateLiveCompositeSupport(ctx, store.validator, run, final, manifest, index, read); err != nil {
			return publicationRecoveryFailure("live_composite_support_invalid", err)
		}
		return nil
	}
	indexSchema, _ := ports.ParseAssetID(artifactwire.SupportIndexV5Schema)
	if err := store.validatePublicationSchema(ctx, indexSchema, index); err != nil {
		return publicationRecoveryFailure("ordinary_recovery_index_invalid", err)
	}
	_, err = coreapp.ValidateOrdinaryRecovery(ctx, store.validator, run, final, manifest, index, func(name string) ([]byte, error) {
		data, err := read(name)
		if err != nil || name != artifactwire.RunPath(run.SessionID().String(), run.RunID().String(), artifactwire.SelectiveRecoveryPath) {
			return data, err
		}
		schema, _ := ports.ParseAssetID(artifactwire.SelectiveRecoveryV1Schema)
		return data, store.validatePublicationSchema(ctx, schema, data)
	})
	if err != nil {
		return publicationRecoveryFailure("ordinary_recovery_support_invalid", err)
	}
	return nil
}

type publicationRecoveryError struct {
	reason string
	cause  error
}

func (err *publicationRecoveryError) Error() string {
	if err == nil || err.cause == nil {
		return err.reason
	}
	return fmt.Sprintf("%s: %v", err.reason, err.cause)
}

func (err *publicationRecoveryError) Unwrap() error { return err.cause }

func publicationRecoveryFailure(reason string, cause error) error {
	return &publicationRecoveryError{reason: reason, cause: cause}
}
