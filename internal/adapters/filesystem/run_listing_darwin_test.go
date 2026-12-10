//go:build darwin && arm64

package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/historical"
	"golang.org/x/sys/unix"
)

const (
	listingSessionA = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	listingSessionB = "s_019f596a-cf80-7c67-b265-f37053d51cd0"
	listingSessionC = "s_019f596a-cf80-7c67-b265-f37053d51cd1"
	listingRunA     = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	listingRunB     = "r_019f596a-cfe4-7c9c-b82e-7149158243bb"
	listingRunC     = "r_019f596a-cfe4-7c9c-b82e-7149158243bc"
)

func listingArtifactRoot(t *testing.T) (string, ports.AnchoredRoot) {
	t.Helper()
	path := filepath.Join(privateTempRoot(t), ".mulgae")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path, mustRoot(t, path)
}

func listingMkdir(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(parts...)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func listingWrite(t *testing.T, path string, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func listingCandidateNames(enumeration ports.RunEnumeration) []string {
	names := make([]string, 0, len(enumeration.Candidates()))
	for _, candidate := range enumeration.Candidates() {
		namespace := "publication"
		if candidate.Namespace() == ports.RunNamespaceDiagnostic {
			namespace = "diagnostic"
		}
		names = append(names, namespace+"/"+candidate.SessionID().String()+"/"+candidate.RunID().String())
	}
	sort.Strings(names)
	return names
}

// snapshotListingTree records every entry's type, mode, size, mtime and
// content digest under root.
func snapshotListingTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(root, path)
		digest := ""
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			digest = hex.EncodeToString(sum[:])
		}
		snapshot[relative] = fmt.Sprintf("%s %d %d %s", info.Mode(), info.Size(), info.ModTime().UnixNano(), digest)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestRunListingEnumeration(t *testing.T) {
	ctx := context.Background()
	t.Run("missing artifact root", func(t *testing.T) {
		root := mustRoot(t, filepath.Join(privateTempRoot(t), ".mulgae"))
		enumeration, err := NewRunListing().EnumerateRuns(ctx, root)
		if err != nil || !enumeration.ArtifactRootAbsent() || len(enumeration.Candidates()) != 0 {
			t.Fatalf("enumeration = %+v, %v", enumeration, err)
		}
		if _, err := os.Lstat(root.String()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("enumeration created the artifact root: %v", err)
		}
	})
	t.Run("initialized project without runs", func(t *testing.T) {
		path, root := listingArtifactRoot(t)
		listingWrite(t, filepath.Join(path, "config.yaml"), "version: 1\n")
		listingWrite(t, filepath.Join(path, "local.yaml"), "version: 1\n")
		listingMkdir(t, path, "store", "epochs")
		listingMkdir(t, path, "exports")
		enumeration, err := NewRunListing().EnumerateRuns(ctx, root)
		if err != nil || enumeration.ArtifactRootAbsent() || len(enumeration.Candidates()) != 0 || enumeration.Unreadable() != 0 {
			t.Fatalf("enumeration = %+v, %v", enumeration, err)
		}
	})
	t.Run("both namespaces with malformed and unsafe entries", func(t *testing.T) {
		path, root := listingArtifactRoot(t)
		listingMkdir(t, path, listingSessionA, listingRunA)
		listingWrite(t, filepath.Join(path, listingSessionA, listingRunB), "not a directory")
		listingMkdir(t, path, listingSessionA, "r_not-a-run")
		listingMkdir(t, path, listingSessionA, "notes")
		listingMkdir(t, path, "s_not-a-session")
		listingMkdir(t, path, "unrelated")
		if err := os.Symlink(t.TempDir(), filepath.Join(path, listingSessionB)); err != nil {
			t.Fatal(err)
		}
		listingMkdir(t, path, listingSessionC)
		if err := os.Chmod(filepath.Join(path, listingSessionC), 0o770); err != nil {
			t.Fatal(err)
		}
		listingMkdir(t, path, "diagnostics", listingSessionA, listingRunC)
		listingMkdir(t, path, "diagnostics", "s_bad")
		listingMkdir(t, path, "diagnostics", "other")
		enumeration, err := NewRunListing().EnumerateRuns(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"diagnostic/" + listingSessionA + "/" + listingRunC,
			"publication/" + listingSessionA + "/" + listingRunA,
			"publication/" + listingSessionA + "/" + listingRunB,
		}
		if got := listingCandidateNames(enumeration); !reflect.DeepEqual(got, want) {
			t.Fatalf("candidates = %v, want %v", got, want)
		}
		// r_not-a-run, s_not-a-session, the symlinked and group-writable
		// sessions, and diagnostics/s_bad.
		if enumeration.Unreadable() != 5 {
			t.Fatalf("unreadable = %d, want 5", enumeration.Unreadable())
		}
		if sessions := enumeration.PublicationSessions(mustListingRun(t, listingRunA)); len(sessions) != 1 || sessions[0].String() != listingSessionA {
			t.Fatalf("publication sessions = %v", sessions)
		}
	})
	t.Run("unsafe artifact root or diagnostics namespace fails", func(t *testing.T) {
		parent := privateTempRoot(t)
		if err := os.Symlink(t.TempDir(), filepath.Join(parent, ".mulgae")); err != nil {
			t.Fatal(err)
		}
		if _, err := NewRunListing().EnumerateRuns(ctx, mustRoot(t, filepath.Join(parent, ".mulgae"))); err == nil {
			t.Fatal("symlinked artifact root accepted")
		}
		path, root := listingArtifactRoot(t)
		listingWrite(t, filepath.Join(path, "diagnostics"), "file")
		if _, err := NewRunListing().EnumerateRuns(ctx, root); err == nil {
			t.Fatal("non-directory diagnostics namespace accepted")
		}
	})
}

func mustListingRun(t *testing.T, value string) domain.RunID {
	t.Helper()
	run, err := domain.ParseRunID(value)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func mustListingSession(t *testing.T, value string) domain.SessionID {
	t.Helper()
	session, err := domain.ParseSessionID(value)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func TestRunListingCandidatePresent(t *testing.T) {
	ctx := context.Background()
	path, root := listingArtifactRoot(t)
	listingMkdir(t, path, listingSessionA, listingRunA)
	listingMkdir(t, path, "diagnostics", listingSessionA, listingRunB)
	for _, test := range []struct {
		namespace ports.RunNamespace
		run       string
		want      bool
	}{
		{ports.RunNamespacePublication, listingRunA, true},
		{ports.RunNamespacePublication, listingRunC, false},
		{ports.RunNamespaceDiagnostic, listingRunB, true},
		{ports.RunNamespaceDiagnostic, listingRunA, false},
	} {
		candidate, _ := ports.NewRunCandidate(test.namespace, mustListingSession(t, listingSessionA), mustListingRun(t, test.run))
		present, err := NewRunListing().CandidatePresent(ctx, root, candidate)
		if err != nil || present != test.want {
			t.Fatalf("%v %s present = %v, %v; want %v", test.namespace, test.run, present, err, test.want)
		}
	}
	if err := os.RemoveAll(filepath.Join(path, listingSessionA)); err != nil {
		t.Fatal(err)
	}
	candidate, _ := ports.NewRunCandidate(ports.RunNamespacePublication, mustListingSession(t, listingSessionA), mustListingRun(t, listingRunA))
	if present, err := NewRunListing().CandidatePresent(ctx, root, candidate); err != nil || present {
		t.Fatalf("removed session present = %v, %v", present, err)
	}
}

func listingSchemaStore(t *testing.T) (*PublicationStore, *jsonschema.Validator) {
	t.Helper()
	schema, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewPublicationStore(schema, publicationStoreTestClock{}, publicationStoreTestIDs{}, NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	return store, schema
}

func listingCorpusCase(t *testing.T, id string) historical.Case {
	t.Helper()
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("historical case %q is absent", id)
	return historical.Case{}
}

func materializeListingCase(t *testing.T, id string) (string, ports.AnchoredRoot) {
	t.Helper()
	path, root := listingArtifactRoot(t)
	if err := listingCorpusCase(t, id).Materialize(path); err != nil {
		t.Fatal(err)
	}
	return path, root
}

// listingRunIDs lists every publication run ID of a materialized tree.
func listingRunIDs(t *testing.T, root ports.AnchoredRoot) []domain.RunID {
	t.Helper()
	enumeration, err := NewRunListing().EnumerateRuns(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var runs []domain.RunID
	for _, candidate := range enumeration.Candidates() {
		if candidate.Namespace() == ports.RunNamespacePublication && !seen[candidate.RunID().String()] {
			seen[candidate.RunID().String()] = true
			runs = append(runs, candidate.RunID())
		}
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].String() < runs[j].String() })
	return runs
}

type listingResolution struct {
	run string
	err string
}

func viewResolve(t *testing.T, store *PublicationStore, root ports.AnchoredRoot, runs []domain.RunID) map[string]listingResolution {
	t.Helper()
	enumeration, err := NewRunListing().EnumerateRuns(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	results := map[string]listingResolution{}
	err = store.WithRunView(context.Background(), root, enumeration, func(view ports.PublicationRunView) error {
		for _, runID := range runs {
			request, err := ports.NewResolvePublicationRunRequest(root, runID, publicationMaximumReadBytes)
			if err != nil {
				return err
			}
			results[runID.String()] = listingResolutionOf(view.ResolveRun(context.Background(), request))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return results
}

func storeResolve(t *testing.T, store *PublicationStore, root ports.AnchoredRoot, runs []domain.RunID) map[string]listingResolution {
	t.Helper()
	results := map[string]listingResolution{}
	for _, runID := range runs {
		request, err := ports.NewResolvePublicationRunRequest(root, runID, publicationMaximumReadBytes)
		if err != nil {
			t.Fatal(err)
		}
		results[runID.String()] = listingResolutionOf(store.ResolveRun(context.Background(), request))
	}
	return results
}

func listingResolutionOf(run ports.PublicationRun, err error) listingResolution {
	if err != nil {
		return listingResolution{err: err.Error()}
	}
	return listingResolution{run: run.SessionID().String() + "/" + run.RunID().String()}
}

func copyListingTree(t *testing.T, source string) (string, ports.AnchoredRoot) {
	t.Helper()
	path, root := listingArtifactRoot(t)
	err := filepath.WalkDir(source, func(current string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(source, current)
		if relative == "." {
			return nil
		}
		target := filepath.Join(path, relative)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(current)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case info.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		default:
			data, err := os.ReadFile(current)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, info.Mode().Perm())
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return path, root
}

func TestPublicationRunPresence(t *testing.T) {
	store, _ := listingSchemaStore(t)
	presence := func(root ports.AnchoredRoot, session, run string) (bool, error) {
		publication, err := ports.NewPublicationRun(root, mustListingSession(t, session), mustListingRun(t, run))
		if err != nil {
			t.Fatal(err)
		}
		return store.publicationRunPresence(context.Background(), publication, publicationMaximumReadBytes)
	}
	committed := listingCorpusCase(t, "ordinary-v2")
	path, root := materializeListingCase(t, committed.ID)
	if present, err := presence(root, committed.SessionID, committed.RunID); err != nil || !present {
		t.Fatalf("committed manifest presence = %v, %v", present, err)
	}
	failed := listingCorpusCase(t, "failed-recovery")
	_, failedRoot := materializeListingCase(t, failed.ID)
	if present, err := presence(failedRoot, failed.SessionID, failed.RunID); err != nil || !present {
		t.Fatalf("recovery manifest presence = %v, %v", present, err)
	}
	listingMkdir(t, path, committed.SessionID, "r_019f596a-cfe4-7c9c-b82e-71491582fffc")
	if present, err := presence(root, committed.SessionID, "r_019f596a-cfe4-7c9c-b82e-71491582fffc"); err != nil || present {
		t.Fatalf("manifestless run presence = %v, %v", present, err)
	}
	manifest := filepath.Join(path, committed.SessionID, committed.RunID, "manifest.json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := "r_019f596a-cfe4-7c9c-b82e-71491582fffa"
	listingWrite(t, filepath.Join(path, committed.SessionID, mismatched, "manifest.json"), string(data))
	if _, err := presence(root, committed.SessionID, mismatched); err == nil {
		t.Fatal("identity-mismatched manifest accepted")
	}
	invalid := "r_019f596a-cfe4-7c9c-b82e-71491582fffb"
	listingWrite(t, filepath.Join(path, committed.SessionID, invalid, "manifest.json"), "{}")
	if _, err := presence(root, committed.SessionID, invalid); err == nil {
		t.Fatal("schema-invalid manifest accepted")
	}
	unsafe := listingMkdir(t, path, committed.SessionID, "r_019f596a-cfe4-7c9c-b82e-7149158243bd")
	if err := os.Symlink(manifest, filepath.Join(unsafe, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := presence(root, committed.SessionID, "r_019f596a-cfe4-7c9c-b82e-7149158243bd"); err == nil {
		t.Fatal("symlinked manifest accepted")
	}
}

var listingLineageCases = []string{"rerun-exact", "delta", "composite-legacy-v1", "recovery-child-v2", "failed-recovery-exact-child"}

// TestReadOnlyRunViewResolveRunMatchesStore pins RV1-R2-F1: on trees whose
// sessions can all be listed, the view resolves exactly as the store does.
func TestReadOnlyRunViewResolveRunMatchesStore(t *testing.T) {
	store, _ := listingSchemaStore(t)
	for _, id := range listingLineageCases {
		t.Run(id, func(t *testing.T) {
			path, root := materializeListingCase(t, id)
			runs := listingRunIDs(t, root)
			c := listingCorpusCase(t, id)
			// A planted two-session duplicate of the case run, and an entry
			// with a valid name and an unsafe type.
			duplicate := filepath.Join(path, listingSessionC, c.RunID)
			listingMkdir(t, duplicate)
			source := filepath.Join(path, c.SessionID, c.RunID)
			for _, name := range []string{"manifest.json", "recovery/manifest.json"} {
				if data, err := os.ReadFile(filepath.Join(source, name)); err == nil {
					listingWrite(t, filepath.Join(duplicate, name), string(data))
				}
			}
			listingWrite(t, filepath.Join(path, c.SessionID, listingRunC), "file")
			runs = append(runs, mustListingRun(t, listingRunC), mustListingRun(t, "r_019f596a-cfe4-7c9c-b82e-71491582ffff"))
			copyPath, copyRoot := copyListingTree(t, path)
			before := snapshotListingTree(t, path)
			got := viewResolve(t, store, root, runs)
			want := storeResolve(t, store, copyRoot, runs)
			for _, runID := range runs {
				g, w := got[runID.String()], want[runID.String()]
				if g != w {
					t.Errorf("run %s: view = %+v, store = %+v", runID, g, w)
				}
			}
			if after := snapshotListingTree(t, path); !reflect.DeepEqual(before, after) {
				t.Fatal("view changed the artifact tree")
			}
			if _, err := os.Lstat(filepath.Join(path, "store", "locks")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("view created store/locks: %v", err)
			}
			_ = copyPath
		})
	}
}

// TestReadOnlyRunViewResolveRunSkipsUnlistableSession pins RV1-R3-F1 and
// D-CO-17: an unlistable session fails every store resolution, while the
// view still resolves every other session's runs and lineage sources.
func TestReadOnlyRunViewResolveRunSkipsUnlistableSession(t *testing.T) {
	store, _ := listingSchemaStore(t)
	inside := "r_019f596a-cfe4-7c9c-b82e-71491582fffe"
	for _, id := range []string{"rerun-exact", "composite-legacy-v1", "recovery-child-v2", "failed-recovery-exact-child"} {
		for _, form := range []string{"group-writable", "regular-file", "symlink"} {
			t.Run(id+"/"+form, func(t *testing.T) {
				cleanPath, cleanRoot := materializeListingCase(t, id)
				runs := listingRunIDs(t, cleanRoot)
				clean := viewResolve(t, store, cleanRoot, runs)
				path, root := copyListingTree(t, cleanPath)
				s3 := filepath.Join(path, listingSessionC)
				switch form {
				case "group-writable":
					listingMkdir(t, s3, inside)
					if err := os.Chmod(s3, 0o770); err != nil {
						t.Fatal(err)
					}
				case "regular-file":
					listingWrite(t, s3, "file")
				case "symlink":
					target := listingMkdir(t, t.TempDir(), inside)
					if err := os.Symlink(filepath.Dir(target), s3); err != nil {
						t.Fatal(err)
					}
				}
				_, storeCopy := copyListingTree(t, path)
				for runID, result := range storeResolve(t, store, storeCopy, runs) {
					if result.err == "" {
						t.Fatalf("precondition: store resolved %s beside an unlistable session", runID)
					}
				}
				enumeration, err := NewRunListing().EnumerateRuns(context.Background(), root)
				if err != nil || enumeration.Unreadable() != 1 {
					t.Fatalf("enumeration unreadable = %d, %v", enumeration.Unreadable(), err)
				}
				got := viewResolve(t, store, root, append(append([]domain.RunID(nil), runs...), mustListingRun(t, inside)))
				for _, runID := range runs {
					if got[runID.String()] != clean[runID.String()] {
						t.Errorf("run %s: view = %+v, without S3 = %+v", runID, got[runID.String()], clean[runID.String()])
					}
				}
				if result := got[inside]; !strings.Contains(result.err, ports.ErrPublicationRunNotFound.Error()) {
					t.Fatalf("run inside S3 = %+v, want not found", result)
				}
			})
		}
	}
}

func listingQueryService(t *testing.T, view ports.PublicationRunView, schema *jsonschema.Validator) *query.Service {
	t.Helper()
	service, err := query.NewService(view, schema, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// TestReadOnlyRunViewReadsHistoricalRuns reads every corpus case that status
// reads through the view: no lock, no write, and the status projection.
func TestReadOnlyRunViewReadsHistoricalRuns(t *testing.T) {
	store, schema := listingSchemaStore(t)
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			path, root := materializeListingCase(t, c.ID)
			_, copyRoot := copyListingTree(t, path)
			runID := mustListingRun(t, c.RunID)
			status, statusErr := func() (query.RunStatus, error) {
				service, err := query.NewService(store, schema, publicationMaximumReadBytes)
				if err != nil {
					return query.RunStatus{}, err
				}
				run, err := service.ResolveRun(context.Background(), copyRoot, runID)
				if err != nil {
					return query.RunStatus{}, err
				}
				return service.ReadRunStatus(context.Background(), run)
			}()
			before := snapshotListingTree(t, path)
			enumeration, err := NewRunListing().EnumerateRuns(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			var listing query.RunListing
			var listingErr error
			if err := store.WithRunView(context.Background(), root, enumeration, func(view ports.PublicationRunView) error {
				service := listingQueryService(t, view, schema)
				run, err := service.ResolveRun(context.Background(), root, runID)
				if err != nil {
					listingErr = err
					return nil
				}
				listing, listingErr = service.ReadRunListing(context.Background(), run)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if (statusErr == nil) != (listingErr == nil) {
				t.Fatalf("status error = %v, listing error = %v", statusErr, listingErr)
			}
			if statusErr == nil && listing.Status.PublicationStatus() != status.PublicationStatus() {
				t.Fatalf("listing publication = %s, status = %s", listing.Status.PublicationStatus(), status.PublicationStatus())
			}
			if after := snapshotListingTree(t, path); !reflect.DeepEqual(before, after) {
				t.Fatal("view read changed the artifact tree")
			}
			if _, err := os.Lstat(filepath.Join(path, "store", "locks")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("view created store/locks: %v", err)
			}
		})
	}
}

// TestReadOnlyRunViewExactInspection pins TE112-R2-O1: exact requests take
// the resume-preflight path status uses; ordinary requests read every state.
func TestReadOnlyRunViewExactInspection(t *testing.T) {
	store, _ := listingSchemaStore(t)
	inspect := func(t *testing.T, root ports.AnchoredRoot, run ports.PublicationRun, exact bool) error {
		t.Helper()
		enumeration, err := NewRunListing().EnumerateRuns(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		var observeErr error
		if err := store.WithRunView(context.Background(), root, enumeration, func(view ports.PublicationRunView) error {
			request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
			if err != nil {
				return err
			}
			if exact {
				request = request.ForExactInspection()
			}
			_, observeErr = view.ObserveRun(context.Background(), request)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return observeErr
	}
	failed := listingCorpusCase(t, "failed-recovery")
	path, root := materializeListingCase(t, failed.ID)
	run, _ := ports.NewPublicationRun(root, mustListingSession(t, failed.SessionID), mustListingRun(t, failed.RunID))
	if err := inspect(t, root, run, false); err != nil {
		t.Fatalf("ordinary retained-failed observation = %v", err)
	}
	exactErr := inspect(t, root, run, true)
	var preflightErr error
	if err := store.WithResumePreflightStore(context.Background(), root, func(preflight ResumePreflightStore) error {
		request, _ := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
		_, preflightErr = preflight.ObserveRun(context.Background(), request.ForExactInspection())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if exactErr == nil || preflightErr == nil || exactErr.Error() != preflightErr.Error() {
		t.Fatalf("exact non-committed observation = %v, resume preflight = %v", exactErr, preflightErr)
	}
	if err := os.RemoveAll(filepath.Join(path, failed.SessionID, failed.RunID)); err != nil {
		t.Fatal(err)
	}
	if err := inspect(t, root, run, true); !errors.Is(err, ports.ErrExactPublicationRunAbsent) {
		t.Fatalf("exact observation of a removed run = %v", err)
	}
}

// TestReadOnlyRunViewLockDiscipline checks the shared-flock wait and the
// single retry when a lock appears during a lockless hold.
func TestReadOnlyRunViewLockDiscipline(t *testing.T) {
	store, _ := listingSchemaStore(t)
	t.Run("lock appeared during a lockless hold", func(t *testing.T) {
		path, root := materializeListingCase(t, "ordinary-v2")
		enumeration, _ := NewRunListing().EnumerateRuns(context.Background(), root)
		calls := 0
		err := store.WithRunView(context.Background(), root, enumeration, func(ports.PublicationRunView) error {
			calls++
			if calls == 1 {
				listingMkdir(t, path, "store", "locks")
				listingWrite(t, filepath.Join(path, "store", "locks", "store.lock"), "")
			}
			return nil
		})
		if err != nil || calls != 2 {
			t.Fatalf("WithRunView = %v after %d reads; want one retry under the lock", err, calls)
		}
	})
	t.Run("shared flock waits for an exclusive holder", func(t *testing.T) {
		path, root := materializeListingCase(t, "ordinary-v2")
		listingMkdir(t, path, "store", "locks")
		lockPath := filepath.Join(path, "store", "locks", "store.lock")
		listingWrite(t, lockPath, "")
		holder, err := unix.Open(lockPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(holder)
		if err := unix.Flock(holder, unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		enumeration, _ := NewRunListing().EnumerateRuns(context.Background(), root)
		var mu sync.Mutex
		read := false
		done := make(chan error, 1)
		go func() {
			done <- store.WithRunView(context.Background(), root, enumeration, func(ports.PublicationRunView) error {
				mu.Lock()
				read = true
				mu.Unlock()
				return nil
			})
		}()
		time.Sleep(150 * time.Millisecond)
		mu.Lock()
		early := read
		mu.Unlock()
		if early {
			t.Fatal("view read while an exclusive holder held the store lock")
		}
		if err := unix.Flock(holder, unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil || !read {
				t.Fatalf("WithRunView = %v, read = %v", err, read)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("view did not proceed after the holder released")
		}
	})
	t.Run("cancellation while waiting", func(t *testing.T) {
		path, root := materializeListingCase(t, "ordinary-v2")
		listingMkdir(t, path, "store", "locks")
		lockPath := filepath.Join(path, "store", "locks", "store.lock")
		listingWrite(t, lockPath, "")
		holder, err := unix.Open(lockPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(holder)
		if err := unix.Flock(holder, unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		enumeration, _ := NewRunListing().EnumerateRuns(context.Background(), root)
		err = store.WithRunView(ctx, root, enumeration, func(ports.PublicationRunView) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WithRunView under a held lock = %v, want the deadline", err)
		}
	})
}

// TestDiagnosticStatusReadNeverPartial races the atomic status writer with
// the listing's diagnostic read: every read decodes a written sequence.
func TestDiagnosticStatusReadNeverPartial(t *testing.T) {
	fixture := newDiagnosticStoreFixture(t)
	root := mustRoot(t, fixture.root)
	concrete := fixture.store.(*DiagnosticStore)
	concrete.operations.afterStatusInstall = func() { time.Sleep(50 * time.Microsecond) }
	const writes = 200
	reader := NewDiagnosticStatusReader()
	initial, err := reader.ReadSessionRunStatus(context.Background(), root, fixture.request.SessionID(), fixture.request.RunID())
	if err != nil {
		t.Fatal(err)
	}
	written := sync.Map{}
	written.Store(initial.LastSequence(), true)
	done := make(chan error, 1)
	go func() {
		for index := 1; index <= writes; index++ {
			event, err := fixture.store.Emit(context.Background(), diagnosticStoreDraft(t, fixture, domain.DiagnosticPublicationStaged))
			if err != nil {
				done <- err
				return
			}
			sequence := event.Sequence()
			written.Store(sequence, true)
			status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
				SessionID: fixture.request.SessionID(), RunID: fixture.request.RunID(), State: domain.RunRunning,
				StartedAt: fixture.request.StartedAt(), UpdatedAt: fixture.request.StartedAt().Add(time.Duration(index) * time.Millisecond), LastSequence: sequence,
			})
			if err != nil {
				done <- err
				return
			}
			if err := fixture.store.ReplaceRunStatus(context.Background(), status); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	reads := 0
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			if reads == 0 {
				t.Fatal("reader never ran")
			}
			return
		default:
		}
		status, err := reader.ReadSessionRunStatus(context.Background(), root, fixture.request.SessionID(), fixture.request.RunID())
		if err != nil {
			t.Fatalf("read %d failed: %v", reads, err)
		}
		if _, ok := written.Load(status.LastSequence()); !ok {
			t.Fatalf("read %d decoded unwritten sequence %d", reads, status.LastSequence())
		}
		reads++
	}
}

// TestIntegrationReadOnlyRunViewSettlementPendingLiveComposite pins RV1-R2-O1:
// a P2-installed live composite whose closed pin is still unsettled is not
// committed in the read-only mode, so the listing counts it, while status's
// adopt mode reads it as committed.
func TestIntegrationReadOnlyRunViewSettlementPendingLiveComposite(t *testing.T) {
	fixture := newLiveCompositeStoreFixture(t)
	pin, _, prepared := fixture.prepare(t)
	ctx, run, root := t.Context(), fixture.child, fixture.child.Root()
	installCompositeFixtureEpoch(t, fixture, prepared)
	fixture.writeJournal(t, domain.JournalManifestCommitted)
	fixture.injectRestartFault(t, "durable-witness")
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	store, _, _ := fixture.restart(t)
	request, err := ports.NewObserveRunRequest(run, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotListingTree(t, root.String())
	enumeration, err := NewRunListing().EnumerateRuns(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	var viewErr, listingErr error
	var viewed ports.PublicationObservation
	var listing query.RunListing
	if err := store.WithRunView(ctx, root, enumeration, func(view ports.PublicationRunView) error {
		viewed, viewErr = view.ObserveRun(ctx, request)
		service := listingQueryService(t, view, fixture.schema)
		listing, listingErr = service.ReadRunListing(ctx, run)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The read-only proof does not establish P2 while the pin is unsettled,
	// so the observation is not committed and the row read fails.
	if viewErr == nil && viewed.ClassifierInput().Observation() == domain.DurableObservationP2Committed {
		t.Fatal("read-only observation adopted an unsettled live composite")
	}
	if listingErr == nil {
		t.Fatalf("listing read = %v; want a counted failure", listing.Status.PublicationStatus())
	}
	if after := snapshotListingTree(t, root.String()); !reflect.DeepEqual(before, after) {
		t.Fatal("read-only observation changed the artifact tree")
	}
	observation, err := store.ObserveRun(ctx, request)
	if err != nil || observation.ClassifierInput().Observation() != domain.DurableObservationP2Committed {
		t.Fatalf("adopt-mode observation = %v, %v; want committed", observation.ClassifierInput().Observation(), err)
	}
}
