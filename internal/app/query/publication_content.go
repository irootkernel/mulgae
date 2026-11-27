package query

import (
	"context"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// PublicationContent is the verified content boundary for local transports.
type PublicationContent interface {
	ReadRequirement(context.Context, ports.PublicationRun, domain.ProjectBinding, string, ContentContinuation) (ContentChunk, error)
	ReadReport(context.Context, ports.PublicationRun, domain.ProjectBinding, string, ContentContinuation) (ContentChunk, error)
	ReadEvidence(context.Context, ports.PublicationRun, domain.ProjectBinding, string, string, int, ContentContinuation) (ContentChunk, error)
	ReadSourceEvidence(context.Context, ports.PublicationRun, domain.ProjectBinding, string, string, int, ContentContinuation) (ContentChunk, error)
	ReadSourceImage(context.Context, ports.PublicationRun, domain.ProjectBinding, string, string, string, ContentContinuation) (ContentChunk, error)
	Inspect(context.Context, ports.PublicationRun, domain.ProjectBinding, InspectionRequest) (Inspection, error)
	ReadFinding(context.Context, ports.PublicationRun, domain.ProjectBinding, string, ContentContinuation) (ContentChunk, error)
	RenderExcerpt(context.Context, ports.PublicationRun, string, string) ([]byte, error)
}
