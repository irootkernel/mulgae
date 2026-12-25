package query

import (
	"bytes"
	"context"

	"encoding/json"
	"errors"
	"sort"

	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func bindContentFixture(t *testing.T, store *queryStore, run ports.PublicationRun, final finalDTO, manifest manifestDTO, additions map[string][]byte) {
	t.Helper()
	prefix := run.SessionID().String() + "/" + run.RunID().String() + "/"
	indexPath := prefix + "support/index.json"
	var index runtimeSupportIndexDTO
	if err := json.Unmarshal(store.auxiliaryArtifacts[indexPath].Bytes(), &index); err != nil {
		t.Fatal(err)
	}
	for path, data := range additions {
		path = prefix + path
		artifact := mustQueryArtifact(t, mustQueryPath(t, path), data)
		store.auxiliaryArtifacts[path] = artifact
		found := false
		for i := range index.Artifacts {
			if index.Artifacts[i].Path == path {
				index.Artifacts[i].SHA256 = artifact.SHA256()
				found = true
			}
		}
		if !found {
			index.Artifacts = append(index.Artifacts, artifactIdentityDTO{Path: path, SHA256: artifact.SHA256()})
		}
	}
	sort.Slice(index.Artifacts, func(i, j int) bool { return index.Artifacts[i].Path < index.Artifacts[j].Path })
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	store.auxiliaryArtifacts[indexPath] = mustQueryArtifact(t, mustQueryPath(t, indexPath), raw)
	manifest.CompositeIdentity.SupportIndex.SHA256 = querySHA(raw)
	rebindInspection(t, store, run, final, manifest)
}

func TestReadContentRoleReportReassemblesAndRejectsTamper(t *testing.T) {
	service, store, run, binding := inspectionFixture(t, 0)
	data := []byte(strings.Repeat("report\t🙂\n", 5000) + "final\n")
	final, _ := decodeFinalDTO(store.snapshot.Final().Bytes())
	manifest, _ := decodeManifestDTO(store.snapshot.Manifest().Bytes())
	manifest.RoleReports[0].SHA256 = querySHA(data)
	manifest.RoleReports[0].ByteLength = len(data)
	bindContentFixture(t, store, run, final, manifest, map[string][]byte{"role-reports/logic.md": data})
	var combined []byte
	continuation := ContentContinuation{}
	for {
		chunk, err := service.ReadReport(context.Background(), run, binding, "logic", continuation, nil)
		if err != nil {
			t.Fatal(err)
		}
		if chunk.Role != "logic" || chunk.RunID != run.RunID().String() || chunk.ContentSHA256 != querySHA(data) || chunk.TotalBytes != int64(len(data)) {
			t.Fatalf("invalid metadata: %+v", chunk)
		}
		combined = append(combined, chunk.Content...)
		if chunk.NextOffset == nil {
			break
		}
		continuation = ContentContinuation{*chunk.NextOffset, chunk.PublicationReceipt, chunk.ContentSHA256}
	}
	if !bytes.Equal(combined, data) {
		t.Fatal("role report bytes changed")
	}
	for _, bad := range []ContentContinuation{{Offset: 1, PublicationReceipt: continuation.PublicationReceipt, ContentSHA256: continuation.ContentSHA256}, {Offset: int64(len(data)), PublicationReceipt: continuation.PublicationReceipt, ContentSHA256: continuation.ContentSHA256}} {
		if _, err := service.ReadReport(context.Background(), run, binding, "logic", bad, nil); !errors.Is(err, ErrCursorInvalid) {
			t.Fatalf("invalid boundary: %v", err)
		}
	}
	if _, err := service.ReadReport(context.Background(), run, binding, "testing", ContentContinuation{}, nil); err == nil {
		t.Fatal("missing role accepted")
	}
	path := run.SessionID().String() + "/" + run.RunID().String() + "/role-reports/logic.md"
	store.auxiliaryArtifacts[path] = mustQueryArtifact(t, mustQueryPath(t, path), []byte("tampered"))
	continuation.PublicationReceipt = "sha256:" + strings.Repeat("9", 64)
	chunk, err := service.ReadReport(context.Background(), run, binding, "logic", continuation, nil)
	if failureClass(t, err) != domain.FailureArtifact || chunk.Content != "" {
		t.Fatalf("tamper lost precedence: %v", err)
	}
}

func TestReadContentRenderedSnapshotReobservesAfterRenderer(t *testing.T) {
	service, store, run, binding := inspectionFixture(t, 0)
	render := func(ctx context.Context, reader ContentReader) ([]byte, error) {
		if _, err := reader.ReadCommitted(ctx, run); err != nil {
			t.Fatal(err)
		}
		store.observation = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshot, 2), domain.JournalCompleted, domain.ExitCommittedPass, 2)
		return []byte("rendered report"), nil
	}
	chunk, err := service.ReadReport(context.Background(), run, binding, "", ContentContinuation{}, render)
	if failureClass(t, err) != domain.FailureArtifact || chunk.Content != "" {
		t.Fatalf("mixed snapshot returned: %v", err)
	}
}

func TestReadContentInterleavingsFailClosed(t *testing.T) {
	target := ""
	excerptPath := func(run ports.PublicationRun) string {
		return run.SessionID().String() + "/" + run.RunID().String() + "/excerpts/F001_1.md"
	}
	bindDefaultExcerpt := func(t *testing.T, store *queryStore, run ports.PublicationRun) {
		final, err := decodeFinalDTO(store.snapshot.Final().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := decodeManifestDTO(store.snapshot.Manifest().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		bindContentFixture(t, store, run, final, manifest, map[string][]byte{"excerpts/F001_1.md": []byte("line one\nline two")})
	}
	for name, render := range map[string]func(t *testing.T, store *queryStore, run ports.PublicationRun) func(context.Context, ContentReader) ([]byte, error){
		"served body changed inside callback": func(t *testing.T, store *queryStore, run ports.PublicationRun) func(context.Context, ContentReader) ([]byte, error) {
			return func(ctx context.Context, reader ContentReader) ([]byte, error) {
				store.auxiliaryArtifacts[excerptPath(run)] = mustQueryArtifact(t, mustQueryPath(t, excerptPath(run)), []byte("changed excerpt"))
				if _, err := reader.RenderExcerptAt(ctx, run, "F001", target, 1); err != nil {
					return nil, err
				}
				return []byte("rendered"), nil
			}
		},
		"identity changed inside callback": func(t *testing.T, store *queryStore, run ports.PublicationRun) func(context.Context, ContentReader) ([]byte, error) {
			return func(ctx context.Context, reader ContentReader) ([]byte, error) {
				store.observation = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshot, 2), domain.JournalCompleted, domain.ExitCommittedPass, 2)
				if _, err := reader.RenderExcerptAt(ctx, run, "F001", target, 1); err != nil {
					return nil, err
				}
				return []byte("rendered"), nil
			}
		},
		"identity changed after callback": func(t *testing.T, store *queryStore, run ports.PublicationRun) func(context.Context, ContentReader) ([]byte, error) {
			return func(context.Context, ContentReader) ([]byte, error) {
				defer func() {
					store.observation = queryP2Observation(t, run, querySnapshotAtEpoch(t, store.snapshot, 2), domain.JournalCompleted, domain.ExitCommittedPass, 2)
				}()
				return []byte("rendered"), nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, run, binding := inspectionFixture(t, 1)
			bindDefaultExcerpt(t, store, run)
			chunk, err := service.ReadReport(context.Background(), run, binding, "", ContentContinuation{}, render(t, store, run))
			if failureClass(t, err) != domain.FailureArtifact || chunk.Content != "" {
				t.Fatalf("interleaving escaped the content guards: %+v/%v", chunk, err)
			}
		})
	}
}

func TestReadSourceEvidenceRejectsReboundAndUnservedCorruptSupport(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, store *queryStore, run ports.PublicationRun){
		"served excerpt rebound": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			path := run.SessionID().String() + "/" + run.RunID().String() + "/excerpts/F001_1.md"
			store.auxiliaryArtifacts[path] = mustQueryArtifact(t, mustQueryPath(t, path), []byte("rebound excerpt"))
		},
		"unserved normalized finding corrupted": func(t *testing.T, store *queryStore, run ports.PublicationRun) {
			path := run.SessionID().String() + "/" + run.RunID().String() + "/excerpts/F001.json"
			store.auxiliaryArtifacts[path] = mustQueryArtifact(t, mustQueryPath(t, path), []byte("{}"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, store, run, binding := liveCommittedFixture(t, 1, 1)
			review, err := service.ReadCommitted(context.Background(), run)
			if err != nil {
				t.Fatal(err)
			}
			mutate(t, store, run)
			chunk, err := service.ReadSourceEvidence(context.Background(), run, binding, "F001", review.SourceIdentitySHA256(), 0, ContentContinuation{})
			if failureClass(t, err) != domain.FailureArtifact || chunk.Content != "" {
				t.Fatalf("live evidence accepted damaged support: %+v/%v", chunk, err)
			}
		})
	}
}
