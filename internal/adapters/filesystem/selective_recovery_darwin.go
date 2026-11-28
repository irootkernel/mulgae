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
func (store *PublicationStore) validateOrdinaryRecovery(ctx context.Context, run ports.PublicationRun, version string, manifest, final []byte) error {
	if !artifactwire.LiveReviewFormat(version) {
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
		file, err := readPublicationFile(run.Root(), path, ordinarySupportReadLimit(kind))
		return file.bytes, err
	}
	index, err := read(indexPath)
	if err != nil {
		return publicationRecoveryFailure("ordinary_recovery_index_invalid", err)
	}
	if version == artifactwire.ReviewArtifactV6 {
		indexSchema, _ := ports.ParseAssetID(artifactwire.SupportIndexV5Schema)
		if err := store.validatePublicationSchema(ctx, indexSchema, index); err != nil {
			return publicationRecoveryFailure("ordinary_recovery_index_invalid", err)
		}
	} else {
		var declared struct {
			SchemaVersion string `json:"schema_version"`
			Index         struct {
				Support artifactwire.ArtifactIdentity `json:"support_index"`
			} `json:"composite_identity"`
		}
		var legacy artifactwire.SupportIndex
		if err := json.Unmarshal(manifest, &declared); err != nil || declared.Index.Support.Path != indexPath || declared.Index.Support.SHA256 != coreapp.RecoveryDigest(index) {
			return publicationRecoveryFailure("ordinary_recovery_index_invalid", fmt.Errorf("legacy ordinary support index is unbound"))
		}
		if err := strictDecodePublicationJSON(index, &legacy); err != nil || legacy.SchemaVersion != artifactwire.LiveSupportIndexVersion(declared.SchemaVersion) {
			return publicationRecoveryFailure("ordinary_recovery_index_invalid", fmt.Errorf("legacy ordinary support index version differs"))
		}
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
