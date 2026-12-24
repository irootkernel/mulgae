package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const reportReuseTargetSHA256 = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// reportEvidenceFinalMutation expands the fixture finding to count evidence
// items with distinct canonical paths and claim-bound excerpt digests.
func reportEvidenceFinalMutation(t *testing.T, count int) func(string) string {
	t.Helper()
	liveID := reportLiveSourceIdentity(t)
	sourceSHA := liveID.SHA256()
	return func(value string) string {
		var document map[string]any
		if err := json.Unmarshal([]byte(value), &document); err != nil {
			t.Fatal(err)
		}
		session := document["session_id"].(string)
		run := document["run_id"].(string)
		review := document["review_id"].(string)
		finding := document["findings"].([]any)[0].(map[string]any)
		items := make([]any, 0, count)
		changes := make([]any, 0, count)
		for i := 0; i < count; i++ {
			path := "internal/example.go"
			if count > 1 {
				path = fmt.Sprintf("internal/example-%d.go", i)
			}
			changes = append(changes, map[string]any{"kind": "included", "before": "", "after": path})
			quote := "line one\nline two"
			digest := reportCurrentExcerptDigest(t, sourceSHA, "worktree", path, 1, 2, []byte(quote))
			items = append(items, map[string]any{
				"source":  map[string]any{"session_id": session, "run_id": run, "review_id": review, "finding_id": "F001", "source_identity_sha256": sourceSHA, "source_excerpt_sha256": digest},
				"current": map[string]any{"source_identity_sha256": sourceSHA, "side": "worktree", "path": path, "line_start": 1, "line_end": 2, "quote": quote, "current_excerpt_sha256": digest, "verification": "verified"},
			})
		}
		sort.Slice(items, func(i, j int) bool {
			left, right := items[i].(map[string]any)["current"].(map[string]any), items[j].(map[string]any)["current"].(map[string]any)
			if left["current_excerpt_sha256"] != right["current_excerpt_sha256"] {
				return left["current_excerpt_sha256"].(string) < right["current_excerpt_sha256"].(string)
			}
			return left["path"].(string) < right["path"].(string)
		})
		finding["evidence"] = items
		document["target"].(map[string]any)["live_source"].(map[string]any)["changes"] = changes
		document["target"].(map[string]any)["live_source"].(map[string]any)["identity"] = json.RawMessage(liveID.Bytes())
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
}

// reportSupportIndexMutation binds a support index to the fixture manifest.
func reportSupportIndexMutation(path, sha256Value string) func(string) string {
	return func(value string) string {
		bound := `"support_index":{"path":` + strconv.Quote(path) + `,"sha256":` + strconv.Quote(sha256Value) + `},"manifest":`
		return strings.Replace(value, `"composite_identity":{"manifest":`, `"composite_identity":{`+bound, 1)
	}
}

// reportEvidenceServiceFixture builds a committed fixture whose finding has
// count evidence items, each with a retained excerpt artifact listed in a
// manifest-bound v1 support index.
func reportEvidenceServiceFixture(t *testing.T, count int) (ports.PublicationRun, query.CommittedReview, *query.Service, *reportQueryStore) {
	t.Helper()
	prefix := "s_019f596a-cf80-7c67-b265-f37053d51ccf/r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	liveID := reportLiveSourceIdentity(t)
	support := map[string]ports.ImmutablePublicationArtifact{}
	entries := make([]string, 0, count+4)
	addSupport := func(rel string, body []byte) ports.ImmutablePublicationArtifact {
		full := prefix + "/" + rel
		art := reportArtifact(t, reportPath(t, full), body)
		support[full] = art
		entries = append(entries, fmt.Sprintf(`{"path":%q,"sha256":%q}`, full, art.SHA256()))
		return art
	}
	addSupport("source/source.json", liveID.Bytes())
	logicRep := addSupport("role-reports/logic.md", []byte("logic report"))
	secRep := addSupport("role-reports/security.md", []byte("security report\n"))
	for i := 0; i < count; i++ {
		addSupport(fmt.Sprintf("excerpts/F001_%d.md", i+1), []byte("line one\nline two"))
	}
	// Build normalized finding artifact matching the mutated final finding!
	tmpRun, _, tmpStore := reportCommittedPartsFixture(t, reportEvidenceFinalMutation(t, count), nil)
	_ = tmpRun
	var tmpFinal struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(tmpStore.snapshot.Final().Bytes(), &tmpFinal); err != nil {
		t.Fatal(err)
	}
	addSupport("excerpts/F001.json", tmpFinal.Findings[0])

	indexPath := prefix + "/support/index.json"
	index := reportArtifact(t, reportPath(t, indexPath), []byte(`{"schema_version":"mulgae-run-support-index.v5","artifacts":[`+strings.Join(entries, ",")+`]}`))
	support[indexPath] = index
	manifestMut := func(v string) string {
		v = reportSupportIndexMutation(indexPath, index.SHA256())(v)
		v = strings.Replace(v, "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", logicRep.SHA256(), 1)
		v = strings.Replace(v, "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", secRep.SHA256(), 1)
		return v
	}
	run, service, store := reportCommittedPartsFixture(t, reportEvidenceFinalMutation(t, count), manifestMut)
	store.auxiliaryArtifacts = support
	review, err := service.ReadCommitted(context.Background(), run)
	if err != nil {
		t.Fatalf("evidence fixture committed read: %v", err)
	}
	return run, review, service, store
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

// TestRenderMixedExcerptFailuresKeepFatalOverPartial pins the partial-error
// contract: a readiness-class excerpt failure may render its state field, but
// a fatal excerpt failure anywhere in the finding still fails the render, and
// no partial report is returned.
func TestRenderMixedExcerptFailuresKeepFatalOverPartial(t *testing.T) {
	readiness, err := domain.NewFailure(renderStage, domain.FailureProviderUnavailable, "current evidence is stale", nil)
	if err != nil {
		t.Fatal(err)
	}
	fatal, err := domain.NewFailure(renderStage, domain.FailureArtifact, "committed excerpt artifact does not match the finding", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, review, _, _ := reportEvidenceServiceFixture(t, 2)
	for name, errs := range map[string]map[int]error{
		"readiness first, fatal second": {1: readiness, 2: fatal},
		"fatal first, readiness second": {1: fatal, 2: readiness},
	} {
		t.Run(name, func(t *testing.T) {
			rendered, renderErr := mustReportService(t, &perIndexExcerptReader{review: review, errs: errs}).Render(context.Background(), mustReuseRun(t))
			if !errors.Is(renderErr, fatal) {
				t.Fatalf("Render() error = %v, want the fatal excerpt failure", renderErr)
			}
			if len(rendered.Bytes()) != 0 {
				t.Fatalf("Render() returned partial markdown: %s", rendered.Bytes())
			}
		})
	}
}

func mustReuseRun(t *testing.T) ports.PublicationRun {
	t.Helper()
	run, err := ports.NewPublicationRun(reuseRoot(t), mustReuseSessionID(t), mustReuseRunID(t, "r_019f596a-cfe4-7c9c-b82e-7149158243ba"))
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func mustReuseRunID(t *testing.T, value string) domain.RunID {
	t.Helper()
	runID, err := domain.ParseRunID(value)
	if err != nil {
		t.Fatal(err)
	}
	return runID
}

func mustReuseSessionID(t *testing.T) domain.SessionID {
	t.Helper()
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	return sessionID
}

func reuseRoot(t *testing.T) ports.AnchoredRoot {
	t.Helper()
	root, err := ports.NewAnchoredRoot("/private/report-test")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// TestReportRenderSingleSupportPassPerRender is the failing-first reuse
// regression for the legacy render path over the query service: one render
// performs one whole-support traversal (one support-index read) plus one
// digest-bound read per served excerpt, with one snapshot read and a single
// final P2 re-observation.
func TestReportRenderSingleSupportPassPerRender(t *testing.T) {
	run, _, service, store := reportEvidenceServiceFixture(t, 3)
	store.observeCalls, store.snapshotReads, store.auxiliaryReads = 0, 0, 0
	store.auxiliaryRequests = nil
	rendered, err := mustReportOpener(t, service).Render(context.Background(), run)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	if len(rendered.Bytes()) == 0 {
		t.Fatal("Render() produced no markdown")
	}
	indexReads := 0
	excerptReads := 0
	for _, request := range store.auxiliaryRequests {
		switch {
		case strings.HasSuffix(request.Path().String(), "/support/index.json"):
			indexReads++
		case strings.Contains(request.Path().String(), "/excerpts/F001_"):
			excerptReads++
		}
	}
	if indexReads != 1 {
		t.Fatalf("whole-support traversals = %d, want 1", indexReads)
	}
	if excerptReads != 6 {
		t.Fatalf("excerpt reads (whole-support verification + served reads) = %d, want 6", excerptReads)
	}
	if store.observeCalls != 2 {
		t.Fatalf("ObserveRun calls = %d, want 2 (initial observation + final confirmation)", store.observeCalls)
	}
	if store.snapshotReads != 1 {
		t.Fatalf("snapshot reads = %d, want 1", store.snapshotReads)
	}
}

// mustReportOpener builds the renderer over a real snapshot opener, so the
// legacy render path is exercised exactly as composition wires it.
func mustReportOpener(t *testing.T, opener SnapshotOpener) *Service {
	t.Helper()
	service, err := NewService(opener)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// TestWithVerifiedSnapshotConfirmsBeforeReturning pins the report-opener
// final confirmation: the unmutated render succeeds, and a publication
// identity change armed after the snapshot read, visible only to that
// confirmation, fails the render without returning markdown.
func TestWithVerifiedSnapshotConfirmsBeforeReturning(t *testing.T) {
	t.Run("stable", func(t *testing.T) {
		run, _, service, _ := reportEvidenceServiceFixture(t, 3)
		rendered, err := mustReportOpener(t, service).Render(context.Background(), run)
		if err != nil {
			t.Fatalf("stable render = %v", err)
		}
		if len(rendered.Bytes()) == 0 {
			t.Fatal("stable render produced no markdown")
		}
	})
	t.Run("identity changed after snapshot", func(t *testing.T) {
		run, _, service, store := reportEvidenceServiceFixture(t, 3)
		store.afterSnapshot = func() {
			store.afterSnapshot = nil
			store.observation = reportEpochTwoObservation(t, store)
		}
		rendered, err := mustReportOpener(t, service).Render(context.Background(), run)
		var failure *domain.Failure
		if !errors.As(err, &failure) || failure.Class() != domain.FailureArtifact {
			t.Fatalf("changed publication rendered: %v (%d bytes)", err, len(rendered.Bytes()))
		}
		if len(rendered.Bytes()) != 0 {
			t.Fatalf("failed render returned markdown: %d bytes", len(rendered.Bytes()))
		}
	})
}

// reportEpochTwoObservation re-observes the fixture publication at epoch two.
func reportEpochTwoObservation(t *testing.T, store *reportQueryStore) ports.PublicationObservation {
	t.Helper()
	epochRecord, err := ports.NewImmutablePublicationArtifact(
		store.snapshot.Epoch().Record().Path(),
		store.snapshot.Epoch().Record().SHA256(),
		store.snapshot.Epoch().Record().Bytes(),
	)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := ports.NewPublicationEpoch(2, epochRecord)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := ports.NewCommittedPublicationSnapshot(store.snapshot.Final(), store.snapshot.Manifest(), store.snapshot.LineageEdge(), epoch)
	if err != nil {
		t.Fatal(err)
	}
	return reportObservationFor(t, changed, 2)
}

func reportObservationFor(t *testing.T, snapshot ports.CommittedPublicationSnapshot, epoch uint64) ports.PublicationObservation {
	t.Helper()
	observation, err := ports.NewCommittedPublicationObservation(domain.JournalCompleted, domain.ExitIncompleteCoverage, epoch, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}
