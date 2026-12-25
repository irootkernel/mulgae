package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func inspectionFixture(t *testing.T, count int) (*Service, *queryStore, ports.PublicationRun, domain.ProjectBinding) {
	t.Helper()
	return liveCommittedFixture(t, count, 1)
}

func TestInspectionPagesBindOnePublicationAndPreserveTotal(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3, 4} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			service, _, run, binding := inspectionFixture(t, count)
			request := InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow, Limit: 2}
			var ids []string
			receipt := ""
			for {
				page, err := service.Inspect(context.Background(), run, binding, request)
				if err != nil {
					t.Fatalf("%v: %v", err, errors.Unwrap(err))
				}
				if page.FindingCount != count || page.ReturnedCount != len(page.Findings) || page.ReturnedCount > 2 {
					t.Fatalf("bad counts: %+v", page)
				}
				if page.CaptureAvailability != "not_captured" || page.CaptureIdentity != "" || page.Receipt == nil {
					t.Fatalf("historical capture: %+v", page)
				}
				if receipt != "" && receipt != page.PublicationReceipt {
					t.Fatal("receipt changed")
				}
				receipt = page.PublicationReceipt
				for _, f := range page.Findings {
					ids = append(ids, f.ID)
					if f.DetailURI == "" || f.Fingerprint == "" {
						t.Fatal("missing reference")
					}
				}
				if page.NextCursor == "" {
					break
				}
				request.Cursor = page.NextCursor
				request.ExpectedPublicationReceipt = receipt
			}
			if len(ids) != count {
				t.Fatalf("lost findings: %v", ids)
			}
			for i, id := range ids {
				if id != fmt.Sprintf("F%03d", i+1) {
					t.Fatal("changed ordering")
				}
			}
		})
	}
}

func TestInspectionRejectsForeignCursorsAndReceipt(t *testing.T) {
	service, _, run, binding := inspectionFixture(t, 3)
	base := InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow, Limit: 2}
	page, err := service.Inspect(context.Background(), run, binding, base)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*InspectionRequest){"filter": func(r *InspectionRequest) { r.MinimumSeverity = domain.SeverityHigh }, "limit": func(r *InspectionRequest) { r.Limit = 1 }, "kind": func(r *InspectionRequest) { r.QueryKind = "findings" }} {
		t.Run(name, func(t *testing.T) {
			r := base
			r.Cursor = page.NextCursor
			change(&r)
			if _, err := service.Inspect(context.Background(), run, binding, r); !errors.Is(err, ErrCursorMismatch) {
				t.Fatalf("got %v", err)
			}
		})
	}
	r := base
	r.Cursor = page.NextCursor
	foreign, _ := domain.ParseProjectBinding("sha256:" + strings.Repeat("2", 64))
	if _, err := service.Inspect(context.Background(), run, foreign, r); !errors.Is(err, ErrCursorMismatch) {
		t.Fatal(err)
	}
	r = base
	r.ExpectedPublicationReceipt = foreign.String()
	if _, err := service.Inspect(context.Background(), run, binding, r); !errors.Is(err, ErrPublicationReceiptMismatch) {
		t.Fatal(err)
	}
	scope := FindingPageScope{binding.String(), page.PublicationReceipt, run.RunID().String(), "inspect", "low", 2}
	r = base
	r.Cursor, _ = EncodeFindingCursor(scope, 4)
	if _, err := service.Inspect(context.Background(), run, binding, r); !errors.Is(err, ErrCursorInvalid) {
		t.Fatal(err)
	}
}

func TestInspectionRejectsCorruptionBeforeExpectedReceipt(t *testing.T) {
	service, store, run, binding := inspectionFixture(t, 1)
	for path := range store.auxiliaryArtifacts {
		if strings.HasSuffix(path, "/support/index.json") {
			delete(store.auxiliaryArtifacts, path)
		}
	}
	_, err := service.Inspect(context.Background(), run, binding, InspectionRequest{QueryKind: "inspect", ExpectedPublicationReceipt: "sha256:" + strings.Repeat("9", 64)})
	if failureClass(t, err) != domain.FailureArtifact {
		t.Fatal(err)
	}
}

func TestInspectionRejectsCleanupAndEpochChangeDuringSupportRead(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		t.Run(fmt.Sprint(cleanup), func(t *testing.T) {
			service, store, run, binding := inspectionFixture(t, 1)
			store.afterAuxiliary = func() {
				store.afterAuxiliary = nil
				if cleanup {
					store.observeErr = ports.ErrPublicationRunNotFound
				} else {
					changed := querySnapshotAtEpoch(t, store.snapshot, 2)
					store.observation = queryP2Observation(t, run, changed, domain.JournalCompleted, domain.ExitCommittedCIRejected, 2)
				}
			}
			page, err := service.Inspect(context.Background(), run, binding, InspectionRequest{QueryKind: "inspect"})
			if failureClass(t, err) != domain.FailureArtifact || page.PublicationReceipt != "" {
				t.Fatalf("mixed result: %+v/%v", page, err)
			}
		})
	}
}

func TestInspectionInterleavingsFailClosedAtEveryObservationPoint(t *testing.T) {
	armAfterSnapshot := func(store *queryStore, mutate func()) {
		store.afterSnapshot = func() {
			store.afterSnapshot = nil
			mutate()
		}
	}
	for name, mutate := range map[string]func(t *testing.T, store *queryStore, run ports.PublicationRun){
		"cleanup after snapshot": func(t *testing.T, store *queryStore, _ ports.PublicationRun) {
			armAfterSnapshot(store, func() { store.observeErr = ports.ErrPublicationRunNotFound })
		},
		"epoch change after snapshot": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			armAfterSnapshot(store, func() {
				store.observation = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshot, 2), domain.JournalCompleted, domain.ExitCommittedCIRejected, 2)
			})
		},
		"same-epoch snapshot swap after snapshot": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			armAfterSnapshot(store, func() {
				store.observation = queryP2Observation(t, run, querySnapshotWithManifestMutation(t, store.snapshot), domain.JournalCompleted, domain.ExitCommittedCIRejected, 1)
			})
		},
		"served role-report body corrupted before call": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			path := run.SessionID().String() + "/" + run.RunID().String() + "/role-reports/logic.md"
			store.auxiliaryArtifacts[path] = mustQueryArtifact(t, mustQueryPath(t, path), []byte("tampered report"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, run, binding := inspectionFixture(t, 1)
			mutate(t, store, run)
			page, err := service.Inspect(context.Background(), run, binding, InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow})
			if failureClass(t, err) != domain.FailureArtifact || page.PublicationReceipt != "" || len(page.Findings) != 0 || page.Receipt != nil {
				t.Fatalf("interleaving escaped the observation guards: %+v/%v", page, err)
			}
		})
	}
}

func TestInspectionRejectsMissingOrReboundRoleReportSupport(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, store *queryStore, run ports.PublicationRun){
		"missing role-report artifact": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			delete(store.auxiliaryArtifacts, run.SessionID().String()+"/"+run.RunID().String()+"/role-reports/logic.md")
		},
		"rebound role-report support": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			final, err := decodeFinalDTO(store.snapshot.Final().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := decodeManifestDTO(store.snapshot.Manifest().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			indexPath := run.SessionID().String() + "/" + run.RunID().String() + "/support/index.json"
			var index runtimeSupportIndexDTO
			if err := json.Unmarshal(store.auxiliaryArtifacts[indexPath].Bytes(), &index); err != nil {
				t.Fatal(err)
			}
			rebound := "sha256:" + strings.Repeat("e", 64)
			for i := range index.Artifacts {
				if strings.HasSuffix(index.Artifacts[i].Path, "/role-reports/logic.md") {
					index.Artifacts[i].SHA256 = rebound
				}
			}
			encoded, err := json.Marshal(index)
			if err != nil {
				t.Fatal(err)
			}
			store.auxiliaryArtifacts[indexPath] = mustQueryArtifact(t, mustQueryPath(t, indexPath), encoded)
			manifest.CompositeIdentity.SupportIndex.SHA256 = querySHA(encoded)
			rebindInspection(t, store, run, final, manifest)
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, run, binding := inspectionFixture(t, 1)
			mutate(t, store, run)
			if _, err := service.Inspect(context.Background(), run, binding, InspectionRequest{QueryKind: "inspect", MinimumSeverity: domain.SeverityLow}); failureClass(t, err) != domain.FailureArtifact {
				t.Fatalf("inspection accepted damaged role-report support: %v", err)
			}
			service, store, run, binding = inspectionFixture(t, 1)
			mutate(t, store, run)
			if _, err := service.ReadRunStatus(context.Background(), run); failureClass(t, err) != domain.FailureArtifact {
				t.Fatalf("status accepted damaged role-report support: %v", err)
			}
		})
	}
}

func TestInspectionRejectsCorruptedUnservedSupport(t *testing.T) {
	service, store, run, binding := liveCommittedFixture(t, 2, 1)
	offPage := run.SessionID().String() + "/" + run.RunID().String() + "/excerpts/F002_1.md"
	store.auxiliaryArtifacts[offPage] = mustQueryArtifact(t, mustQueryPath(t, offPage), []byte("corrupted unserved excerpt"))
	page, err := service.Inspect(context.Background(), run, binding, InspectionRequest{QueryKind: "findings", MinimumSeverity: domain.SeverityLow, Limit: 1})
	if failureClass(t, err) != domain.FailureArtifact || page.PublicationReceipt != "" {
		t.Fatalf("corrupted unserved support escaped verification: %+v/%v", page, err)
	}
}

func TestReadFindingInterleavingsAfterSnapshotFailClosed(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, store *queryStore, run ports.PublicationRun){
		"cleanup after snapshot": func(t *testing.T, store *queryStore, _ ports.PublicationRun) {
			store.afterSnapshot = func() {
				store.afterSnapshot = nil
				store.observeErr = ports.ErrPublicationRunNotFound
			}
		},
		"epoch change after snapshot": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			store.afterSnapshot = func() {
				store.afterSnapshot = nil
				store.observation = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshot, 2), domain.JournalCompleted, domain.ExitCommittedCIRejected, 2)
			}
		},
		"served excerpt corrupted before call": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			final, err := decodeFinalDTO(store.snapshot.Final().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := decodeManifestDTO(store.snapshot.Manifest().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			bindContentFixture(t, store, run, final, manifest, map[string][]byte{"excerpts/F001_1.md": []byte("line one\nline two")})
			path := run.SessionID().String() + "/" + run.RunID().String() + "/excerpts/F001_1.md"
			store.auxiliaryArtifacts[path] = mustQueryArtifact(t, mustQueryPath(t, path), []byte("corrupted excerpt"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, run, binding := inspectionFixture(t, 1)
			mutate(t, store, run)
			chunk, err := service.ReadFinding(context.Background(), run, binding, "F001", ContentContinuation{})
			if failureClass(t, err) != domain.FailureArtifact || chunk.Content != "" {
				t.Fatalf("interleaving escaped the finding-detail guards: %+v/%v", chunk, err)
			}
		})
	}
}

func rebindInspection(t *testing.T, store *queryStore, run ports.PublicationRun, final finalDTO, manifest manifestDTO) {
	t.Helper()
	raw, err := json.Marshal(final)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ports.NewFinalReviewIdentity(store.snapshot.Final().Identity().ReviewID(), store.snapshot.Final().Identity().Path(), querySHA(raw))
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := ports.NewFinalReviewArtifact(id, raw)
	if err != nil {
		t.Fatal(err)
	}
	manifest.FinalReview.SHA256 = id.SHA256()
	manifest.RecoveryJournal.ExpectedFinal.SHA256 = id.SHA256()
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	store.snapshot, err = ports.NewCommittedPublicationSnapshot(artifact, mustQueryArtifact(t, store.snapshot.Manifest().Path(), raw), store.snapshot.LineageEdge(), store.snapshot.Epoch())
	if err != nil {
		t.Fatal(err)
	}
	store.observation = queryP2Observation(t, run, store.snapshot, domain.JournalCompleted, domain.OperationalExitCode(manifest.ExitCode), store.snapshot.Epoch().Value())
}
