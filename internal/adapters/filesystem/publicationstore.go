// Package filesystem provides Darwin filesystem adapters for ports.
package filesystem

import (
	"context"
	"fmt"
	"reflect"
	"time"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	finalReviewSchemaAsset       = artifactwire.ReviewArtifactV1Schema
	runManifestSchemaAsset       = artifactwire.RunManifestV1Schema
	compositeFinalSchemaAsset    = artifactwire.CompositeReviewArtifactV1Schema
	compositeManifestSchemaAsset = artifactwire.CompositeRunManifestV1Schema
)

// PublicationSchemaValidator validates the two consumer-owned publication
// schemas. The concrete JSON Schema adapter satisfies this interface directly.
type PublicationSchemaValidator interface {
	Validate(context.Context, ports.AssetID, []byte) error
}

// ReviewIDGenerator is the narrow identity dependency required by publication.
type ReviewIDGenerator interface {
	NewReviewID(time.Time) (domain.ReviewID, error)
}

// ResumeParentVerifier reads the protected parent through the transaction's
// non-adopting view.
type ResumeParentVerifier func(context.Context, ports.AnchoredRoot, domain.RunID) (*coreapp.LiveCompositeParentMaterial, error)

// PublicationStore is the Darwin durable publication authority. Mutations are
// serialized by the project-local on-disk flock.
type PublicationStore struct {
	validator            PublicationSchemaValidator
	clock                ports.Clock
	ids                  ReviewIDGenerator
	writer               ports.SecureFileWriter
	resumeParentVerifier ResumeParentVerifier

	finalSchema             ports.AssetID
	manifestSchema          ports.AssetID
	compositeFinalSchema    ports.AssetID
	compositeManifestSchema ports.AssetID
	operations              publicationStoreOperations
}

// validatedFinalSecureWriter is an adapter-private capability. Only canonical
// final-review bytes that PublicationStore has bound to a run and validated
// against the final schema may reach this method.
type validatedFinalSecureWriter interface {
	writeValidatedFinal(context.Context, ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error)
}

type authorizedRunSupportSecureWriter interface {
	writeAuthorizedRunSupport(context.Context, ports.SecureWriteRequest) (ports.SecureWriteReceipt, *ports.DropMetadata, error)
}
type publicationStoreOperations struct {
	fsync       func(int) error
	renameatxNp func(int, string, int, string, uint32) error
}

// NewPublicationStore constructs a durable publication adapter. It performs no
// filesystem I/O; roots are validated by each operation's PublicationRun.
func NewPublicationStore(
	validator PublicationSchemaValidator,
	clock ports.Clock,
	ids ReviewIDGenerator,
	writer ports.SecureFileWriter,
) (*PublicationStore, error) {
	if nilInterface(validator) {
		return nil, fmt.Errorf("publication store: nil schema validator")
	}
	if nilInterface(clock) {
		return nil, fmt.Errorf("publication store: nil clock")
	}
	if nilInterface(ids) {
		return nil, fmt.Errorf("publication store: nil review ID generator")
	}
	if nilInterface(writer) {
		return nil, fmt.Errorf("publication store: nil secure file writer")
	}
	finalSchema, err := ports.ParseAssetID(finalReviewSchemaAsset)
	if err != nil {
		return nil, fmt.Errorf("publication store: final schema asset: %w", err)
	}
	manifestSchema, err := ports.ParseAssetID(runManifestSchemaAsset)
	if err != nil {
		return nil, fmt.Errorf("publication store: manifest schema asset: %w", err)
	}
	compositeFinalSchema, err := ports.ParseAssetID(compositeFinalSchemaAsset)
	if err != nil {
		return nil, fmt.Errorf("publication store: composite final schema asset: %w", err)
	}
	compositeManifestSchema, err := ports.ParseAssetID(compositeManifestSchemaAsset)
	if err != nil {
		return nil, fmt.Errorf("publication store: composite manifest schema asset: %w", err)
	}
	return &PublicationStore{
		validator:               validator,
		clock:                   clock,
		ids:                     ids,
		writer:                  writer,
		finalSchema:             finalSchema,
		manifestSchema:          manifestSchema,
		compositeFinalSchema:    compositeFinalSchema,
		compositeManifestSchema: compositeManifestSchema,
	}, nil
}

func nilInterface(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
