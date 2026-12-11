package query

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
)

// TestReadRunStatusBoundReceiptParity shows that a bound status read reports
// the receipt inspect forms for the same binding, that a nil binding reads
// exactly what ReadRunStatus reads, and that the extra reads are the role
// reports inspect itself reads, once each.
func TestReadRunStatusBoundReceiptParity(t *testing.T) {
	for _, fixture := range []struct {
		name  string
		build func(*testing.T) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding)
	}{
		{"live", func(t *testing.T) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding) {
			return liveCommittedFixture(t, 1, 1)
		}},
		{"historical v1", func(t *testing.T) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding) {
			return inspectionFixture(t, 1)
		}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			service, store, run, binding := fixture.build(t)
			inspection, err := service.Inspect(ctx, run, binding, InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow})
			if err != nil {
				t.Fatal(err)
			}

			service, store, run, binding = fixture.build(t)
			store.auxiliaryRequests = nil
			native, err := service.ReadRunStatus(ctx, run)
			if err != nil {
				t.Fatal(err)
			}
			nativeReads := store.auxiliaryRequests

			service, store, run, _ = fixture.build(t)
			store.auxiliaryRequests = nil
			unbound, err := service.ReadRunStatusBound(ctx, run, nil)
			if err != nil || !reflect.DeepEqual(readCounts(store.auxiliaryRequests), readCounts(nativeReads)) || unbound.ObservedPublicationReceipt() != "" || unbound.RecordedPublicationReceipt() != "" {
				t.Fatalf("an unbound read differs from ReadRunStatus: %v", err)
			}
			if native.ObservedPublicationReceipt() != "" || native.RecordedPublicationReceipt() != "" {
				t.Fatal("ReadRunStatus formed a receipt")
			}

			service, store, run, binding = fixture.build(t)
			store.auxiliaryRequests = nil
			bound, err := service.ReadRunStatusBound(ctx, run, &binding)
			if err != nil {
				t.Fatal(err)
			}
			if bound.ObservedPublicationReceipt() != inspection.PublicationReceipt || bound.RecordedPublicationReceipt() != "" {
				t.Fatalf("bound receipt %q, inspect %q", bound.ObservedPublicationReceipt(), inspection.PublicationReceipt)
			}
			// The bound read is the native reads plus the extra ones.
			extra := readCounts(store.auxiliaryRequests)
			for path, count := range readCounts(nativeReads) {
				if extra[path] < count {
					t.Fatalf("the bound read skipped a native read of %s", path)
				}
				if extra[path] -= count; extra[path] == 0 {
					delete(extra, path)
				}
			}
			reports := map[string]int{}
			for _, report := range native.RoleReportURIs() {
				reports[report.URI[strings.LastIndex(report.URI, "/")+1:]] = 0
			}
			if len(reports) == 0 {
				t.Fatal("the fixture has no role report")
			}
			for path, count := range extra {
				name := path[strings.LastIndex(path, "/")+1:]
				if _, report := reports[name]; !report && !strings.HasSuffix(path, "/target/capture-manifest.json") {
					t.Fatalf("extra read %q is neither a role report nor the capture manifest", path)
				}
				reports[name] += count
			}
			for name, count := range reports {
				if count != 1 {
					t.Fatalf("role report %s read %d extra times", name, count)
				}
			}
		})
	}
}

// readCounts counts the auxiliary reads per path; the order of verified
// support reads is not fixed.
func readCounts(requests []ports.ReadAuxiliaryArtifactRequest) map[string]int {
	counts := map[string]int{}
	for _, request := range requests {
		counts[request.Path().String()]++
	}
	return counts
}

// TestReadRunStatusBoundFormationFailure fails the receipt formation after the
// status projection verified: the bound read fails closed as an artifact
// failure, where the native read succeeds.
func TestReadRunStatusBoundFormationFailure(t *testing.T) {
	ctx := context.Background()
	service, store, run, _ := inspectionFixture(t, 1)
	store.auxiliaryRequests = nil
	if _, err := service.ReadRunStatus(ctx, run); err != nil {
		t.Fatal(err)
	}
	nativeReads := len(store.auxiliaryRequests)
	service, store, run, binding := inspectionFixture(t, 1)
	reads := 0
	store.afterAuxiliary = func() {
		if reads++; reads > nativeReads {
			store.auxiliaryErr = errors.New("role report is unreadable")
		}
	}
	if _, err := service.ReadRunStatusBound(ctx, run, &binding); failureClass(t, err) != domain.FailureArtifact {
		t.Fatalf("formation failure = %v", err)
	}
}

// TestFormObservedReceiptLiveComposite covers the live-composite branch: the
// recorded receipt is copied with the observed binding, so no store read is
// added, and without a binding only the recorded identity is formed.
func TestFormObservedReceiptLiveComposite(t *testing.T) {
	raw, err := os.ReadFile("../../builtin/assets/examples/publication-receipt.v3.valid.json")
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := DecodeInspectionReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	recordedIdentity, err := recorded.Identity()
	if err != nil {
		t.Fatal(err)
	}
	service, store, _, _ := liveCommittedFixture(t, 1, 1)
	binding, err := domain.ParseProjectBinding("sha256:" + strings.Repeat("9", 64))
	if err != nil || binding.String() == recorded.ProjectBinding {
		t.Fatalf("observed binding = %v", err)
	}
	observed := recorded
	observed.ProjectBinding = binding.String()
	observedIdentity, err := observed.Identity()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		binding  *domain.ProjectBinding
		observed string
	}{
		{&binding, observedIdentity.String()},
		{nil, ""},
	} {
		status := RunStatus{hasFinalPath: true, recordedInspection: &recorded}
		store.auxiliaryReads, store.snapshotReads, store.observeCalls = 0, 0, 0
		if err := service.formObservedReceipt(context.Background(), service.newReadContext(), nil, test.binding, &status); err != nil {
			t.Fatal(err)
		}
		if status.ObservedPublicationReceipt() != test.observed || status.RecordedPublicationReceipt() != recordedIdentity.String() {
			t.Fatalf("receipts = %q %q", status.ObservedPublicationReceipt(), status.RecordedPublicationReceipt())
		}
		if store.auxiliaryReads != 0 || store.snapshotReads != 0 || store.observeCalls != 0 {
			t.Fatalf("the live-composite branch read the store: %d %d %d", store.auxiliaryReads, store.snapshotReads, store.observeCalls)
		}
	}
	invalid := recorded
	invalid.RunType = string(domain.RunTypeReview)
	status := RunStatus{hasFinalPath: true, recordedInspection: &invalid}
	if err := service.formObservedReceipt(context.Background(), service.newReadContext(), nil, &binding, &status); failureClass(t, err) != domain.FailureArtifact {
		t.Fatalf("invalid recorded receipt = %v", err)
	}
	// A status without a final path forms nothing.
	status = RunStatus{recordedInspection: &recorded}
	if err := service.formObservedReceipt(context.Background(), service.newReadContext(), nil, &binding, &status); err != nil || status.RecordedPublicationReceipt() != "" {
		t.Fatalf("non-final status = %v %q", err, status.RecordedPublicationReceipt())
	}
}

var gulCursorToken = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`)

// TestFindingCursorsMeetGulPredicate pages real finding cursors one finding at
// a time. Each emitted cursor is a bounded token of the safe alphabet, split
// as <base64url>.<hex>, whose payload is strict JSON with no absolute path and
// no ref; the last page has no cursor.
func TestFindingCursorsMeetGulPredicate(t *testing.T) {
	for _, fixture := range []struct {
		name  string
		build func(*testing.T) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding)
	}{
		{"live", func(t *testing.T) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding) {
			return liveCommittedFixture(t, 3, 1)
		}},
		{"historical v1", func(t *testing.T) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding) {
			return inspectionFixture(t, 3)
		}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			service, _, run, binding := fixture.build(t)
			request := InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow, Limit: 1}
			pages := 0
			for {
				page, err := service.Inspect(context.Background(), run, binding, request)
				if err != nil {
					t.Fatal(err)
				}
				if pages++; page.NextCursor == "" {
					break
				}
				cursor := page.NextCursor
				if len(cursor) > 4096 || !gulCursorToken.MatchString(cursor) {
					t.Fatalf("cursor %q fails the token rule", cursor)
				}
				payload, digest, ok := strings.Cut(cursor, ".")
				if _, err := hex.DecodeString(digest); !ok || err != nil || digest == "" {
					t.Fatalf("cursor %q has no hex digest", cursor)
				}
				raw, err := base64.RawURLEncoding.DecodeString(payload)
				if err != nil {
					t.Fatalf("cursor %q payload: %v", cursor, err)
				}
				var object map[string]any
				if err := strictjson.DecodeObject(raw, &object); err != nil {
					t.Fatalf("cursor %q payload: %v", cursor, err)
				}
				for _, value := range object {
					if text, ok := value.(string); ok && (strings.HasPrefix(text, "/") || strings.Contains(text, "aq:")) {
						t.Fatalf("cursor %q payload holds %q", cursor, text)
					}
				}
				request.Cursor, request.ExpectedPublicationReceipt = cursor, page.PublicationReceipt
			}
			if pages != 3 {
				t.Fatalf("pages = %d, want 3", pages)
			}
		})
	}
}
