package report

import (
	"context"
	"strconv"

	"github.com/irootkernel/mulgae/internal/ports"
)

// PublicationReportService supplies a rendered report and its verified source IDs.
type PublicationReportService interface {
	Render(context.Context, ports.PublicationRun) (RenderedReport, error)
}

// RenderedReport is a caller-owned report projection for one committed run.
type RenderedReport struct {
	Markdown  []byte
	RunID     string
	SourceIDs []string
}

// NewPublicationReportService adapts the existing report service for transport callers.
// A nil service remains nil for optional dependency validation.
func NewPublicationReportService(service *Service) PublicationReportService {
	if service == nil {
		return nil
	}
	return publicationReportAdapter{service: service}
}

type publicationReportAdapter struct {
	service *Service
}

func (adapter publicationReportAdapter) Render(
	ctx context.Context,
	run ports.PublicationRun,
) (RenderedReport, error) {
	rendered, err := adapter.service.Render(ctx, run)
	if err != nil {
		return RenderedReport{}, err
	}
	return RenderedReport{
		Markdown: rendered.Bytes(),
		RunID:    rendered.RunID().String(),
		SourceIDs: []string{
			"report:review:" + rendered.ReviewID().String(),
			"report:final:" + rendered.FinalSHA256(),
			"report:manifest:" + rendered.ManifestSHA256(),
			"report:lineage:" + rendered.LineageEdgeSHA256(),
			"report:epoch:" + strconv.FormatUint(rendered.Epoch(), 10),
		},
	}, nil
}
