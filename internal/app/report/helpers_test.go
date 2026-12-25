package report

import (
	"context"
	"encoding/json"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/ports"
	"strconv"
	"strings"
)

func reportSupportIndexMutation(path, sha256Value string) func(string) string {
	return func(value string) string {
		bound := `"support_index":{"path":` + strconv.Quote(path) + `,"sha256":` + strconv.Quote(sha256Value) + `},"manifest":`
		return strings.Replace(value, `"composite_identity":{"manifest":`, `"composite_identity":{`+bound, 1)
	}
}

type perIndexExcerptReader struct {
	review query.CommittedReview
	errs   map[int]error
}

func (reader *perIndexExcerptReader) ReadCommitted(context.Context, ports.PublicationRun) (query.CommittedReview, error) {
	return reader.review, nil
}

func (reader *perIndexExcerptReader) RenderExcerptAt(_ context.Context, _ ports.PublicationRun, _, _ string, index int) ([]byte, error) {
	if err, ok := reader.errs[index]; ok {
		return nil, err
	}
	return []byte("line one\nline two"), nil
}

func (reader *perIndexExcerptReader) WithVerifiedSnapshot(ctx context.Context, _ ports.PublicationRun, use func(context.Context, query.ContentReader) error) error {
	return use(ctx, reader)
}

type strictCompatibilityDTO struct {
	Text     string                   `json:"text"`
	Integer  int64                    `json:"integer"`
	Unsigned uint64                   `json:"unsigned"`
	Float    float64                  `json:"float"`
	Number   json.Number              `json:"number"`
	Value    any                      `json:"value"`
	Raw      json.RawMessage          `json:"raw"`
	Children []strictCompatibilityDTO `json:"children"`
}
