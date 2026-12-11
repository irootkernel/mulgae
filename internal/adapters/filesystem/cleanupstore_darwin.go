//go:build darwin && arm64

package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/irootkernel/mulgae/internal/app/clean"
	"github.com/irootkernel/mulgae/internal/app/recovery"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

const (
	cleanupPlanDirectory = "store/clean/plans"
	cleanupTombDirectory = "store/clean/tombstones"
	cleanupMaximumBytes  = int64(32 << 20)
)

// CleanupStore is the durable, root-confined implementation of clean.ApplyStore.
// The caller owns policy resolution; this adapter owns only observation and effects.
type CleanupStore struct {
	root               ports.AnchoredRoot
	publication        *PublicationStore
	clock              ports.Clock
	operations         secureWriterOperations
	coordinationProofs map[string]cleanupCoordinationProof
	resumeRecovery     ResumePublicationRecovery
}

var _ clean.ApplyStore = (*CleanupStore)(nil)

func (store *CleanupStore) SetResumeRecovery(recover ResumePublicationRecovery) {
	store.resumeRecovery = recover
}

func NewCleanupStore(root ports.AnchoredRoot, publication *PublicationStore, clock ports.Clock) (*CleanupStore, error) {
	if !root.Valid() || publication == nil || clock == nil {
		return nil, errors.New("cleanup store: root, publication authority, and clock are required")
	}
	if err := publication.valid(); err != nil {
		return nil, fmt.Errorf("cleanup store: publication authority: %w", err)
	}
	return &CleanupStore{root: root, publication: publication, clock: clock, operations: defaultSecureWriterOperations()}, nil
}

// Observe reads a cleanup snapshot without creating lock or journal state.
// Concurrent filesystem changes fail closed through the snapshot's bounded,
// identity-checked reads.
func (store *CleanupStore) Observe(ctx context.Context) (clean.RetentionSnapshot, error) {
	if store == nil || store.publication == nil {
		return clean.RetentionSnapshot{}, errors.New("cleanup store: publication authority is required")
	}
	return store.snapshot(ctx, true)
}

// WithCleanupTransaction uses PublicationStore's authoritative lock namespace.
func (store *CleanupStore) WithCleanupTransaction(ctx context.Context, callback func(clean.CleanupTransaction) error) error {
	if store == nil || store.publication == nil || callback == nil {
		return errors.New("cleanup store: publication authority and transaction callback are required")
	}
	return store.publication.withLockContext(ctx, store.root, func(tx context.Context) error {
		if err := store.publication.reconcileResumePins(tx, store.root, store.resumeRecovery); err != nil {
			return err
		}
		scoped := *store
		scoped.coordinationProofs = nil
		return callback(cleanupTransaction{CleanupStore: &scoped, context: tx})
	})
}

type cleanupTransaction struct {
	*CleanupStore
	context context.Context
}

func (transaction cleanupTransaction) Snapshot(_ context.Context) (clean.RetentionSnapshot, error) {
	transaction.coordinationProofs = make(map[string]cleanupCoordinationProof)
	return transaction.CleanupStore.snapshot(transaction.context, false)
}
func (transaction cleanupTransaction) PersistDryRunPlan(ctx context.Context, plan clean.CleanPlan) error {
	return transaction.CleanupStore.persistDryRunPlan(ctx, plan)
}
func (transaction cleanupTransaction) ClearDryRunPlans(ctx context.Context) error {
	return transaction.CleanupStore.clearDryRunPlans(ctx)
}

// PersistDryRunPlan commits an immutable canonical dry-run receipt by hash.
func (store *CleanupStore) PersistDryRunPlan(ctx context.Context, plan clean.CleanPlan) error {
	if store == nil {
		return errors.New("cleanup store: nil store")
	}
	return store.WithCleanupTransaction(ctx, func(transaction clean.CleanupTransaction) error {
		return transaction.PersistDryRunPlan(ctx, plan)
	})
}

// PersistDryRunPlan implements clean.CleanupTransaction and must be called
// while the transaction lock is held.
func (store *CleanupStore) persistDryRunPlan(ctx context.Context, plan clean.CleanPlan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if plan.SchemaVersion != clean.SchemaVersion || plan.Mode != "dry_run" || plan.ApplyIdentity != nil || !cleanupSHA256(plan.PlanHash) {
		return errors.New("cleanup store: invalid dry-run plan")
	}
	hash, err := clean.PlanHash(plan)
	if err != nil || hash != plan.PlanHash {
		return errors.New("cleanup store: dry-run plan hash mismatch")
	}
	data, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	return store.writeImmutable(filepath.Join(cleanupPlanDirectory, strings.TrimPrefix(hash, "sha256:")+".json"), data)
}

func (store *CleanupStore) Snapshot(ctx context.Context) (clean.RetentionSnapshot, error) {
	if store == nil || store.publication == nil {
		return clean.RetentionSnapshot{}, errors.New("cleanup store: publication authority is required")
	}
	var snapshot clean.RetentionSnapshot
	err := store.publication.withLock(ctx, store.root, func() error {
		var err error
		snapshot, err = store.snapshot(ctx, false)
		return err
	})
	return snapshot, err
}

func (store *CleanupStore) snapshot(ctx context.Context, readOnly bool) (clean.RetentionSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return clean.RetentionSnapshot{}, err
	}
	runs, edges, protectedBytes, material, err := store.observeRuns(ctx, readOnly)
	if err != nil {
		return clean.RetentionSnapshot{}, err
	}
	pins, err := observeResumePins(store.root)
	if err != nil {
		return clean.RetentionSnapshot{}, err
	}
	protected := make(map[string]bool, len(pins)*2)
	for _, pin := range pins {
		protected[pin.Parent.RunID] = true
		protected[pin.RunID] = true
	}
	for i := range runs {
		if protected[runs[i].RunID] {
			runs[i].Active = true
		}
	}
	if len(pins) != 0 {
		evidence, err := json.Marshal(pins)
		if err != nil {
			return clean.RetentionSnapshot{}, err
		}
		material = append(material, evidence...)
	}
	digest := sha256.Sum256(material)
	value := int64(uint64(digest[0])<<56|uint64(digest[1])<<48|uint64(digest[2])<<40|uint64(digest[3])<<32|uint64(digest[4])<<24|uint64(digest[5])<<16|uint64(digest[6])<<8|uint64(digest[7])) & 0x7fffffffffffffff
	if value == 0 {
		value = 1
	}
	return clean.RetentionSnapshot{Now: store.clock.Now().UTC(), StoreEpoch: clean.StoreEpoch{Value: value, SHA256: "sha256:" + hex.EncodeToString(digest[:])}, Runs: runs, Edges: edges, ProtectedRegularFileBytes: protectedBytes}, nil
}

func (store *CleanupStore) clearDryRunPlans(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	directory, err := walkPrivateDirectory(store.root, []string{"store", "clean", "plans"}, false)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer closeFD(directory)
	names, err := cleanupDirNames(directory)
	if err != nil {
		return err
	}
	for _, name := range names {
		if len(name) != 69 || !strings.HasSuffix(name, ".json") {
			return errors.New("cleanup store: invalid transient journal name")
		}
		hash := "sha256:" + strings.TrimSuffix(name, ".json")
		if !cleanupSHA256(hash) {
			return errors.New("cleanup store: invalid transient journal hash")
		}
		if _, err := store.DryRunPlan(ctx, hash); err != nil {
			return err
		}
		if err := unix.Unlinkat(directory, name, 0); err != nil {
			return err
		}
	}
	return unix.Fsync(directory)
}

func (store *CleanupStore) DryRunPlan(ctx context.Context, hash string) (clean.CleanPlan, error) {
	if err := ctx.Err(); err != nil {
		return clean.CleanPlan{}, err
	}
	if !cleanupSHA256(hash) {
		return clean.CleanPlan{}, errors.New("cleanup store: invalid plan hash")
	}
	data, err := store.readRegular(filepath.Join(cleanupPlanDirectory, strings.TrimPrefix(hash, "sha256:")+".json"))
	if err != nil {
		return clean.CleanPlan{}, err
	}
	var plan clean.CleanPlan
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return clean.CleanPlan{}, fmt.Errorf("cleanup store: decode persisted plan: %w", err)
	}
	if plan.SchemaVersion != clean.SchemaVersion || plan.Mode != "dry_run" || plan.ApplyIdentity != nil || plan.PlanHash != hash {
		return clean.CleanPlan{}, errors.New("cleanup store: invalid persisted plan")
	}
	computed, err := clean.PlanHash(plan)
	if err != nil || computed != hash {
		return clean.CleanPlan{}, errors.New("cleanup store: persisted plan hash mismatch")
	}
	return plan.Clone(), nil
}

func (store *CleanupStore) Tombstones(ctx context.Context) ([]clean.Tombstone, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := walkPrivateDirectory(store.root, []string{"store", "clean", "tombstones"}, false)
	if errors.Is(err, unix.ENOENT) {
		return []clean.Tombstone{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer closeFD(dir)
	entries, err := cleanupDirNames(dir)
	if err != nil {
		return nil, err
	}
	out := make([]clean.Tombstone, 0, len(entries))
	for _, name := range entries {
		data, err := cleanupReadRegularAt(dir, name)
		if err != nil {
			return nil, err
		}
		tombstone, err := decodeCleanupTombstone(data)
		if err != nil {
			return nil, err
		}
		if name != cleanupTombstoneName(tombstone) {
			return nil, errors.New("cleanup store: tombstone filename does not match body")
		}
		out = append(out, tombstone)
	}
	return out, nil
}

func (store *CleanupStore) Tombstone(ctx context.Context, tombstone clean.Tombstone) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !cleanupTombstone(tombstone) {
		return errors.New("cleanup store: invalid tombstone")
	}
	if err := store.rejectProtectedResumeRun(tombstone.RunID); err != nil {
		return err
	}
	data, err := json.Marshal(tombstone)
	if err != nil {
		return err
	}
	return store.writeImmutable(filepath.Join(cleanupTombDirectory, cleanupTombstoneName(tombstone)), data)
}

func (store *CleanupStore) DeleteTombstoned(ctx context.Context, tombstone clean.Tombstone) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !cleanupTombstone(tombstone) {
		return errors.New("cleanup store: invalid tombstone")
	}
	if err := store.rejectProtectedResumeRun(tombstone.RunID); err != nil {
		return err
	}
	name := cleanupTombstoneName(tombstone)
	directory, err := walkPrivateDirectory(store.root, []string{"store", "clean", "tombstones"}, false)
	if err != nil {
		return fmt.Errorf("cleanup store: open tombstone directory: %w", err)
	}
	defer closeFD(directory)
	data, err := cleanupReadRegularAt(directory, name)
	if err != nil {
		return fmt.Errorf("cleanup store: tombstone absent: %w", err)
	}
	persisted, err := decodeCleanupTombstone(data)
	if err != nil {
		return err
	}
	if persisted != tombstone {
		return errors.New("cleanup store: tombstone body does not match deletion request")
	}
	directoryID, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		return fmt.Errorf("cleanup store: tombstone directory identity: %w", err)
	}
	if err := store.deleteRun(tombstone.RunID); err != nil {
		return err
	}
	if err := revalidatePrivateDirectory(store.root, []string{"store", "clean", "tombstones"}, directoryID, defaultSecureWriterOperations()); err != nil {
		return fmt.Errorf("cleanup store: tombstone directory changed before removal: %w", err)
	}
	if err := unix.Unlinkat(directory, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Fsync(directory)
}

func (store *CleanupStore) rejectProtectedResumeRun(runID string) error {
	pins, err := observeResumePins(store.root)
	if err != nil {
		return err
	}
	for _, pin := range pins {
		if pin.RunID == runID || pin.Parent.RunID == runID {
			return errors.New("cleanup store: run is protected by an unsettled resume")
		}
	}
	return nil
}

func (store *CleanupStore) observeRuns(ctx context.Context, readOnly bool) ([]clean.RunObservation, []clean.LineageEdgeObservation, int64, []byte, error) {
	entries, err := os.ReadDir(store.root.String())
	if err != nil {
		return nil, nil, 0, nil, err
	}
	var runs []clean.RunObservation
	var edges []clean.LineageEdgeObservation
	hashInput := make([]byte, 0)
	for _, session := range entries {
		if !strings.HasPrefix(session.Name(), "s_") {
			continue
		}
		sessionID, err := domain.ParseSessionID(session.Name())
		if err != nil {
			continue
		}
		sessionPath := filepath.Join(store.root.String(), session.Name())
		si, err := os.Lstat(sessionPath)
		if err != nil || !si.IsDir() || si.Mode()&os.ModeSymlink != 0 {
			continue
		}
		children, err := os.ReadDir(sessionPath)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		for _, child := range children {
			if !strings.HasPrefix(child.Name(), "r_") {
				continue
			}
			runID, err := domain.ParseRunID(child.Name())
			if err != nil {
				continue
			}
			runPath := filepath.Join(sessionPath, child.Name())
			info, err := os.Lstat(runPath)
			observation := clean.RunObservation{RunID: child.Name(), SessionID: session.Name(), Kind: clean.RunKindPublication, Corrupt: err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0}
			material := []byte(session.Name() + "/" + child.Name() + "\x00")
			if !observation.Corrupt {
				observation.RegularFileBytes, err = lstatTreeBytes(runPath)
				if err != nil {
					observation.Corrupt = true
				} else {
					run, runErr := ports.NewPublicationRun(store.root, sessionID, runID)
					request, requestErr := ports.NewObserveRunRequest(run, cleanupMaximumBytes)
					if runErr != nil || requestErr != nil {
						observation.Corrupt = true
					} else {
						publication, snapshot, observeErr := store.publication.observePublication(ctx, request, readOnly)
						if observeErr == nil && publication.ClassifierInput().Observation() == domain.DurableObservationP0None {
							recovered, recoveryErr := recovery.ReadRetentionMetadata(ctx, lockedRecoveryReader{}, store.publication.validator, run, cleanupMaximumBytes)
							if recoveryErr != nil {
								observation.Corrupt = true
							} else {
								observation.Completed = true
								material = append(material, recovered.Manifest().Bytes()...)
								if source, ok := recovered.Parent(); ok {
									path, pathErr := recovery.ManifestPath(run)
									if pathErr != nil {
										return nil, nil, 0, nil, pathErr
									}
									edges = append(edges, clean.LineageEdgeObservation{LineageEdgeRef: clean.LineageEdgeRef{ParentRunID: source.RunID().String(), ChildRunID: child.Name(), EdgePath: path.String(), SHA256: recovered.Manifest().SHA256()}, Valid: true})
								}
							}
						} else if observeErr != nil || publication.ClassifierInput().Observation() != domain.DurableObservationP2Committed || snapshot == nil || !snapshot.Valid() {
							observation.Corrupt = true
						} else {
							final := snapshot.Final()
							manifest := snapshot.Manifest()
							lineage := snapshot.LineageEdge()
							epoch := snapshot.Epoch().Record()
							completedAt, completed := authoritativeCompletion(manifest.Bytes())
							if !completed {
								observation.Corrupt = true
							} else {
								observation.Corrupt = store.verifyLiveCleanupSupport(ctx, run, manifest.Bytes()) != nil
								material = append(material, final.Bytes()...)
								material = append(material, manifest.Bytes()...)
								material = append(material, lineage.Bytes()...)
								material = append(material, epoch.Bytes()...)
								observation.Completed = true
								observation.CompletedAt = completedAt
								observation.Committed = true
								if parent, ok := authoritativeLineageParent(lineage.Bytes(), child.Name()); ok {
									edges = append(edges, clean.LineageEdgeObservation{
										LineageEdgeRef: clean.LineageEdgeRef{ParentRunID: parent, ChildRunID: child.Name(), EdgePath: lineage.Path().String(), SHA256: lineage.SHA256()},
										Valid:          true,
									})
								}
							}
						}
					}
				}
			}
			observation.Active = !observation.Completed
			material = append(material, []byte(fmt.Sprintf("\x00%t:%t:%t:%t:%d\n", observation.Completed, observation.Active, observation.Committed, observation.Corrupt, observation.RegularFileBytes))...)
			hashInput = append(hashInput, material...)
			runs = append(runs, observation)
		}
	}
	protectedBytes, diagnosticMaterial, err := store.observeDiagnosticRuns(ctx, &runs)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	hashInput = append(hashInput, diagnosticMaterial...)
	sort.Slice(runs, func(i, j int) bool { return runs[i].RunID < runs[j].RunID })
	sort.Slice(edges, func(i, j int) bool { return edges[i].ChildRunID < edges[j].ChildRunID })
	return runs, edges, protectedBytes, hashInput, nil
}

func (store *CleanupStore) verifyLiveCleanupSupport(ctx context.Context, run ports.PublicationRun, manifestBytes []byte) error {
	var manifest struct {
		SchemaVersion     string `json:"schema_version"`
		CompositeIdentity struct {
			SupportIndex struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
			} `json:"support_index"`
		} `json:"composite_identity"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	if !artifactwire.LiveManifestFormat(manifest.SchemaVersion) {
		return nil
	}
	ref := manifest.CompositeIdentity.SupportIndex
	indexPath, err := ports.NewSafeRelativePath(ref.Path)
	if err != nil || !cleanupSHA256(ref.SHA256) {
		return errors.New("cleanup store: invalid live support index identity")
	}
	indexKind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), indexPath)
	if err != nil || indexKind != ports.RunSupportArtifactSupportIndex {
		return errors.New("cleanup store: invalid live support index path")
	}
	indexFile, err := readPublicationFile(run.Root(), indexPath, math.MaxInt64-1)
	if err != nil || indexFile.sha256 != ref.SHA256 {
		return errors.New("cleanup store: live support index is absent or changed")
	}
	var index artifactwire.SupportIndex
	if err := strictDecodePublicationJSON(indexFile.bytes, &index); err != nil {
		return err
	}
	expectedIndex := artifactwire.LiveSupportIndexVersion(manifest.SchemaVersion)
	if index.SchemaVersion != expectedIndex || index.Artifacts == nil {
		return errors.New("cleanup store: invalid live support index")
	}
	seen := map[string]bool{indexPath.String(): true}
	for _, item := range index.Artifacts {
		if err := ctx.Err(); err != nil {
			return err
		}
		path, err := ports.NewSafeRelativePath(item.Path)
		if err != nil || seen[item.Path] || !cleanupSHA256(item.SHA256) {
			return errors.New("cleanup store: invalid live support identity")
		}
		kind, err := ports.ClassifyRunSupportArtifactPath(run.SessionID(), run.RunID(), path)
		if err != nil {
			return err
		}
		if kind == ports.RunSupportArtifactSelectiveRecovery && expectedIndex != artifactwire.SupportIndexV5 {
			return errors.New("cleanup store: legacy support index declares selective recovery")
		}
		seen[item.Path] = true
		if err := verifyCleanupSupportHash(run.Root(), path, item.SHA256); err != nil {
			return err
		}
	}
	return nil
}

func verifyCleanupSupportHash(root ports.AnchoredRoot, path ports.SafeRelativePath, expected string) error {
	parts, name, err := splitDestination(path)
	if err != nil {
		return err
	}
	directory, err := walkPrivateDirectory(root, parts, false)
	if err != nil {
		return err
	}
	defer closeFD(directory)
	identity, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		return err
	}
	// Provider reports and observations have no byte ceiling. Hash them with a
	// fixed buffer instead of loading the retained content into memory.
	file, exists, err := observePublicationFileHash(directory, name, math.MaxInt64-1)
	if err != nil {
		return err
	}
	if !exists || file.sha256 != expected {
		return errors.New("cleanup store: indexed support is absent or changed")
	}
	return revalidatePrivateDirectory(root, parts, identity, defaultSecureWriterOperations())
}

func (store *CleanupStore) observeDiagnosticRuns(ctx context.Context, runs *[]clean.RunObservation) (int64, []byte, error) {
	diagnosticsRoot := filepath.Join(store.root.String(), "diagnostics")
	rootInfo, err := os.Lstat(diagnosticsRoot)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, nil
	}
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return 0, []byte("diagnostics\x00unsafe\n"), nil
	}
	sessions, err := os.ReadDir(diagnosticsRoot)
	if err != nil {
		return 0, nil, err
	}
	publicationByRun := make(map[string]int, len(*runs))
	for index := range *runs {
		publicationByRun[(*runs)[index].RunID] = index
	}
	var protectedBytes int64
	material := make([]byte, 0)
	for _, sessionEntry := range sessions {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		sessionID, parseErr := domain.ParseSessionID(sessionEntry.Name())
		sessionPath := filepath.Join(diagnosticsRoot, sessionEntry.Name())
		sessionInfo, statErr := os.Lstat(sessionPath)
		if parseErr != nil || statErr != nil || !sessionInfo.IsDir() || sessionInfo.Mode()&os.ModeSymlink != 0 {
			material = append(material, []byte("diagnostics/"+sessionEntry.Name()+"\x00unsafe\n")...)
			continue
		}
		runEntries, readErr := os.ReadDir(sessionPath)
		if readErr != nil {
			return 0, nil, readErr
		}
		for _, runEntry := range runEntries {
			runID, parseErr := domain.ParseRunID(runEntry.Name())
			if parseErr != nil {
				material = append(material, []byte("diagnostics/"+sessionEntry.Name()+"/"+runEntry.Name()+"\x00malformed\n")...)
				continue
			}
			runPath := filepath.Join(sessionPath, runEntry.Name())
			runInfo, statErr := os.Lstat(runPath)
			observation := clean.RunObservation{RunID: runEntry.Name(), SessionID: sessionEntry.Name(), Kind: clean.RunKindDiagnosticOnly}
			matchingPublication := -1
			if index, ok := publicationByRun[runEntry.Name()]; ok && (*runs)[index].SessionID == sessionEntry.Name() {
				matchingPublication = index
			}
			intent, present, intentErr := store.readCoordinationProof(sessionID, runID)
			material = append(material, []byte("coordination/"+sessionEntry.Name()+"/"+runEntry.Name()+"\x00"+intent.material+"\n")...)
			if present && store.coordinationProofs != nil {
				store.coordinationProofs[sessionEntry.Name()+"/"+runEntry.Name()] = intent
			}
			observation.Corrupt = intentErr != nil || !present
			observation.Active = intent.protected || !present
			if matchingPublication >= 0 {
				publication := &(*runs)[matchingPublication]
				publication.Corrupt = publication.Corrupt || observation.Corrupt
				publication.Active = publication.Active || observation.Active
			}
			if statErr != nil || !runInfo.IsDir() || runInfo.Mode()&os.ModeSymlink != 0 {
				observation.Corrupt = true
				if matchingPublication < 0 {
					*runs = append(*runs, observation)
				}
				material = append(material, diagnosticObservationMaterial(observation, nil)...)
				continue
			}
			bytes, treeErr := lstatTreeBytes(runPath)
			if treeErr != nil {
				observation.Corrupt = true
				if matchingPublication < 0 {
					*runs = append(*runs, observation)
				}
				material = append(material, diagnosticObservationMaterial(observation, nil)...)
				continue
			}
			statusBytes, readErr := os.ReadFile(filepath.Join(runPath, "status.json"))
			status, statusErr := decodeCleanupDiagnosticStatus(statusBytes, sessionID, runID)
			observation.RegularFileBytes = bytes
			if readErr != nil || statusErr != nil {
				observation.Corrupt = true
				if matchingPublication >= 0 {
					if protectedBytes > math.MaxInt64-bytes {
						return 0, nil, errors.New("cleanup store: protected diagnostic bytes overflow")
					}
					protectedBytes += bytes
				} else {
					*runs = append(*runs, observation)
				}
				material = append(material, diagnosticObservationMaterial(observation, statusBytes)...)
				continue
			}
			completedAt, terminal := cleanupDiagnosticCompletion(status)
			observation.Completed = terminal
			observation.CompletedAt = completedAt
			observation.Active = observation.Active || !terminal
			p2URI, hasP2 := status.P2URI()
			expectedP2 := ".mulgae/" + sessionEntry.Name() + "/" + runEntry.Name() + "/manifest.json"
			linked := matchingPublication >= 0 && terminal && hasP2 && p2URI.String() == expectedP2 && !observation.Active && !observation.Corrupt
			switch {
			case linked:
				publication := &(*runs)[matchingPublication]
				if publication.RegularFileBytes > math.MaxInt64-bytes {
					return 0, nil, errors.New("cleanup store: linked diagnostic bytes overflow")
				}
				publication.RegularFileBytes += bytes
			case matchingPublication >= 0:
				if protectedBytes > math.MaxInt64-bytes {
					return 0, nil, errors.New("cleanup store: protected diagnostic bytes overflow")
				}
				protectedBytes += bytes
			case terminal && !hasP2:
				*runs = append(*runs, observation)
			default:
				observation.DiagnosticProtected = terminal
				*runs = append(*runs, observation)
			}
			material = append(material, diagnosticObservationMaterial(observation, statusBytes)...)
		}
	}
	return protectedBytes, material, nil
}

func decodeCleanupDiagnosticStatus(data []byte, sessionID domain.SessionID, runID domain.RunID) (ports.RuntimeDiagnosticRunStatus, error) {
	if err := rejectLegacyDiagnosticStatus(data); err != nil {
		return ports.RuntimeDiagnosticRunStatus{}, err
	}
	if err := rejectDuplicatePublicationJSONKeys(data); err != nil {
		return ports.RuntimeDiagnosticRunStatus{}, err
	}
	var wire runtimeDiagnosticRunStatusWire
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return ports.RuntimeDiagnosticRunStatus{}, errors.New("cleanup store: malformed diagnostic status")
	}
	if !acceptedDiagnosticRunStatusSchema(wire.SchemaVersion) || wire.SessionID != sessionID.String() || wire.RunID != runID.String() || !wire.DiagnosticOnly || wire.PublicationAuthority {
		return ports.RuntimeDiagnosticRunStatus{}, errors.New("cleanup store: invalid diagnostic status authority or identity")
	}
	startedAt, startedErr := parseCleanupDiagnosticTime(wire.StartedAt)
	updatedAt, updatedErr := parseCleanupDiagnosticTime(wire.UpdatedAt)
	completedAt, completedErr := parseOptionalCleanupDiagnosticTime(wire.CompletedAt)
	if startedErr != nil || updatedErr != nil || completedErr != nil {
		return ports.RuntimeDiagnosticRunStatus{}, errors.New("cleanup store: invalid diagnostic status time")
	}
	p2URI := ports.SafeRelativePath{}
	if wire.P2URI != "" {
		var err error
		p2URI, err = ports.NewSafeRelativePath(wire.P2URI)
		if err != nil {
			return ports.RuntimeDiagnosticRunStatus{}, errors.New("cleanup store: invalid diagnostic P2 URI")
		}
	}
	rows, err := diagnosticRoleFailures(wire)
	if err != nil {
		return ports.RuntimeDiagnosticRunStatus{}, err
	}
	admission, err := decodeRunStatusAdmission(wire)
	if err != nil {
		return ports.RuntimeDiagnosticRunStatus{}, err
	}
	status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{Admission: admission, RoleFailures: rows, SessionID: sessionID, RunID: runID, State: wire.State, StartedAt: startedAt, UpdatedAt: updatedAt, CompletedAt: completedAt, HasCompletedAt: wire.CompletedAt != "", SelectedRoles: wire.SelectedRoles, RolePathTotal: wire.RolePathTotal, RolePathCompleted: wire.RolePathCompleted, RolePathFailed: wire.RolePathFailed, LastSequence: wire.LastSequence, TerminalCause: wire.TerminalCause, TerminalPhase: wire.TerminalPhase, P2URI: p2URI, HasP2URI: wire.P2URI != "", DroppedEvents: wire.DroppedEvents})
	if err != nil {
		return ports.RuntimeDiagnosticRunStatus{}, err
	}
	_, terminal := cleanupDiagnosticCompletion(status)
	if terminal != (wire.CompletedAt != "") {
		return ports.RuntimeDiagnosticRunStatus{}, errors.New("cleanup store: inconsistent diagnostic terminal status")
	}
	return status, nil
}

func parseCleanupDiagnosticTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, errors.New("noncanonical diagnostic time")
	}
	return parsed.UTC(), nil
}

func parseOptionalCleanupDiagnosticTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	return parseCleanupDiagnosticTime(value)
}

func cleanupDiagnosticCompletion(status ports.RuntimeDiagnosticRunStatus) (*time.Time, bool) {
	switch status.State() {
	case domain.RunCompleted, domain.RunDegraded, domain.RunFailed, domain.RunCancelled:
		completedAt, ok := status.CompletedAt()
		if !ok {
			return nil, false
		}
		return &completedAt, true
	default:
		return nil, false
	}
}

func diagnosticObservationMaterial(observation clean.RunObservation, status []byte) []byte {
	material := []byte("diagnostics/" + observation.SessionID + "/" + observation.RunID + "\x00")
	material = append(material, status...)
	return append(material, []byte(fmt.Sprintf("\x00%t:%t:%t:%t:%d\n", observation.Completed, observation.Active, observation.Corrupt, observation.DiagnosticProtected, observation.RegularFileBytes))...)
}

func authoritativeCompletion(data []byte) (*time.Time, bool) {
	var manifest struct {
		State       string  `json:"state"`
		CompletedAt *string `json:"completed_at"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if err := decoder.Decode(&manifest); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, false
	}
	switch manifest.State {
	case "completed", "degraded", "failed":
	default:
		return nil, false
	}
	if manifest.CompletedAt == nil {
		return nil, false
	}
	completedAt, err := time.Parse(time.RFC3339Nano, *manifest.CompletedAt)
	if err != nil || completedAt.UTC().Format(time.RFC3339Nano) != *manifest.CompletedAt {
		return nil, false
	}
	return &completedAt, true
}
func authoritativeLineageParent(data []byte, child string) (string, bool) {
	var edge struct {
		Child struct {
			RunID string `json:"run_id"`
		} `json:"child"`
		ParentRunID string `json:"parent_run_id"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if err := decoder.Decode(&edge); err != nil || decoder.Decode(&struct{}{}) != io.EOF || edge.Child.RunID != child {
		return "", false
	}
	if _, err := domain.ParseRunID(edge.ParentRunID); err != nil {
		return "", false
	}
	return edge.ParentRunID, true
}
func lstatTreeBytes(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink in run")
		}
		if info.Mode().IsRegular() {
			if info.Size() > cleanupMaximumBytes-total {
				return errors.New("run byte overflow")
			}
			total += info.Size()
		}
		return nil
	})
	return total, err
}
func (store *CleanupStore) deleteRun(id string) error {
	rootFD, err := unix.Open(store.root.String(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cleanup store: open artifact root: %w", err)
	}
	defer unix.Close(rootFD)
	names, err := cleanupDirNames(rootFD)
	if err != nil {
		return err
	}
	sessionName := ""
	for _, name := range names {
		if _, err := domain.ParseSessionID(name); err != nil {
			continue
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(rootFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		sessionFD, err := unix.Openat(rootFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		err = unix.Fstatat(sessionFD, id, &stat, unix.AT_SYMLINK_NOFOLLOW)
		unix.Close(sessionFD)
		if err == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			if sessionName != "" {
				return errors.New("cleanup store: duplicate canonical run ID")
			}
			sessionName = name
		}
	}
	var expectedDiagnostic cleanupCoordinationProof
	var expectedDiagnosticPresent bool
	var publicationSessionID domain.SessionID
	runID, err := domain.ParseRunID(id)
	if err != nil {
		return err
	}
	if sessionName != "" {
		publicationSessionID, err = domain.ParseSessionID(sessionName)
		if err != nil {
			return err
		}
		expectedDiagnostic, expectedDiagnosticPresent, err = store.readCoordinationProof(publicationSessionID, runID)
		if err != nil {
			return err
		}
		if expectedDiagnosticPresent {
			if err := store.admitCoordinationDeletion(publicationSessionID, runID, expectedDiagnostic); err != nil {
				return err
			}
		} else if _, existed := store.coordinationProofs[sessionName+"/"+id]; existed {
			return errors.New("cleanup store: diagnostic run changed after snapshot")
		}
	}
	diagnosticSession, err := store.deletableDiagnosticSession(id, sessionName)
	if err != nil {
		return err
	}
	if diagnosticSession != "" {
		if err := store.deleteDiagnosticRun(diagnosticSession, id); err != nil {
			return err
		}
		expectedDiagnosticPresent = false
	}
	if sessionName == "" {
		return nil
	}
	sessionFD, err := unix.Openat(rootFD, sessionName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cleanup store: reopen session: %w", err)
	}
	defer unix.Close(sessionFD)
	if err := cleanupRemoveTreeAtGuarded(sessionFD, id, func(_ int) error {
		current, present, err := store.readCoordinationProof(publicationSessionID, runID)
		if err != nil || present != expectedDiagnosticPresent || present && current != expectedDiagnostic {
			return errors.New("cleanup store: diagnostic coordination changed before publication deletion")
		}
		return nil
	}); err != nil {
		return fmt.Errorf("cleanup store: remove run: %w", err)
	}
	if err := unix.Fsync(sessionFD); err != nil {
		return fmt.Errorf("cleanup store: sync run parent: %w", err)
	}
	return nil
}

func (store *CleanupStore) deletableDiagnosticSession(id, publicationSession string) (string, error) {
	rootFD, err := unix.Open(store.root.String(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("cleanup store: open artifact root for diagnostic selection: %w", err)
	}
	defer unix.Close(rootFD)
	diagnosticsFD, err := unix.Openat(rootFD, "diagnostics", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cleanup store: open diagnostic namespace: %w", err)
	}
	defer unix.Close(diagnosticsFD)
	entries, err := cleanupDirNames(diagnosticsFD)
	if err != nil {
		return "", fmt.Errorf("cleanup store: read diagnostic namespace: %w", err)
	}
	found := ""
	for _, entry := range entries {
		sessionID, parseErr := domain.ParseSessionID(entry)
		if parseErr != nil || publicationSession != "" && entry != publicationSession {
			continue
		}
		sessionFD, openErr := unix.Openat(diagnosticsFD, entry, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			if publicationSession == "" {
				return "", errors.New("cleanup store: diagnostic-only session is unsafe")
			}
			return "", nil
		}
		var stat unix.Stat_t
		statErr := unix.Fstatat(sessionFD, id, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(statErr, unix.ENOENT) {
			unix.Close(sessionFD)
			continue
		}
		if statErr != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
			unix.Close(sessionFD)
			if publicationSession == "" {
				return "", errors.New("cleanup store: diagnostic-only deletion target is unsafe")
			}
			return "", nil
		}
		runFD, openErr := unix.Openat(sessionFD, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(sessionFD)
		if openErr != nil {
			if publicationSession == "" {
				return "", errors.New("cleanup store: diagnostic-only deletion target changed")
			}
			return "", nil
		}
		runID, parseErr := domain.ParseRunID(id)
		if parseErr != nil {
			unix.Close(runFD)
			return "", errors.New("cleanup store: invalid diagnostic deletion run ID")
		}
		statusBytes, readErr := cleanupReadRegularAt(runFD, "status.json")
		intent, intentErr := cleanupCoordinationProofAt(runFD, sessionID, runID)
		unix.Close(runFD)
		if intentErr != nil {
			return "", fmt.Errorf("cleanup store: unsafe coordination intent: %w", intentErr)
		}
		if err := store.admitCoordinationDeletion(sessionID, runID, intent); err != nil {
			return "", err
		}
		status, statusErr := decodeCleanupDiagnosticStatus(statusBytes, sessionID, runID)
		_, terminal := cleanupDiagnosticCompletion(status)
		if readErr != nil || statusErr != nil || !terminal {
			if publicationSession == "" {
				return "", errors.New("cleanup store: diagnostic-only deletion target changed")
			}
			return "", nil
		}
		p2URI, hasP2 := status.P2URI()
		expectedP2 := ".mulgae/" + entry + "/" + id + "/manifest.json"
		if publicationSession == "" {
			if hasP2 {
				return "", errors.New("cleanup store: diagnostic-only deletion target changed")
			}
		} else if !hasP2 || p2URI.String() != expectedP2 {
			return "", nil
		}
		if found != "" {
			return "", errors.New("cleanup store: duplicate diagnostic run ID")
		}
		found = entry
	}
	return found, nil
}

func (store *CleanupStore) deleteDiagnosticRun(session, id string) error {
	rootFD, err := unix.Open(store.root.String(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cleanup store: open artifact root for diagnostic deletion: %w", err)
	}
	defer unix.Close(rootFD)
	diagnosticsFD, err := unix.Openat(rootFD, "diagnostics", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cleanup store: open diagnostic namespace: %w", err)
	}
	defer unix.Close(diagnosticsFD)
	sessionFD, err := unix.Openat(diagnosticsFD, session, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("cleanup store: open diagnostic session: %w", err)
	}
	defer unix.Close(sessionFD)
	sessionID, sessionErr := domain.ParseSessionID(session)
	runID, runErr := domain.ParseRunID(id)
	if sessionErr != nil || runErr != nil {
		return errors.New("cleanup store: invalid diagnostic identity")
	}
	expected, present, err := store.readCoordinationProof(sessionID, runID)
	if err != nil || !present {
		return errors.New("cleanup store: diagnostic coordination unavailable before deletion")
	}
	if err := store.admitCoordinationDeletion(sessionID, runID, expected); err != nil {
		return err
	}
	if err := cleanupRemoveTreeAtGuarded(sessionFD, id, func(fd int) error {
		proof, err := cleanupCoordinationProofAt(fd, sessionID, runID)
		if err != nil {
			return err
		}
		if proof != expected {
			return errors.New("cleanup store: diagnostic coordination changed before unlink")
		}
		return store.admitCoordinationDeletion(sessionID, runID, proof)
	}); err != nil {
		return fmt.Errorf("cleanup store: remove diagnostic run: %w", err)
	}
	if err := unix.Fsync(sessionFD); err != nil {
		return fmt.Errorf("cleanup store: sync diagnostic session: %w", err)
	}
	return unix.Fsync(diagnosticsFD)
}

func cleanupDirNames(fd int) ([]string, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(dup), "cleanup directory")
	defer file.Close()
	return file.Readdirnames(-1)
}

func cleanupRemoveTreeAt(parentFD int, name string) error {
	return cleanupRemoveTreeAtGuarded(parentFD, name, nil)
}

func cleanupRemoveTreeAtGuarded(parentFD int, name string, guard func(int) error) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("unsafe deletion target")
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil || opened.Dev != stat.Dev || opened.Ino != stat.Ino {
		closeFD(fd)
		return errors.New("cleanup store: deletion directory changed")
	}
	if guard != nil {
		if err := guard(fd); err != nil {
			closeFD(fd)
			return err
		}
	}
	names, err := cleanupDirNames(fd)
	if err == nil {
		for _, child := range names {
			if child == "." || child == ".." {
				continue
			}
			var childStat unix.Stat_t
			if err = unix.Fstatat(fd, child, &childStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				break
			}
			if childStat.Mode&unix.S_IFMT == unix.S_IFDIR {
				err = cleanupRemoveTreeAt(fd, child)
			} else {
				err = unix.Unlinkat(fd, child, 0)
			}
			if err != nil {
				break
			}
		}
	}
	if closeErr := unix.Close(fd); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil || opened.Dev != stat.Dev || opened.Ino != stat.Ino {
		return errors.New("cleanup store: deletion directory changed before unlink")
	}
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}
func (store *CleanupStore) readRegular(relative string) ([]byte, error) {
	parts, name, err := cleanupImmutablePath(relative)
	if err != nil {
		return nil, err
	}
	directory, err := walkPrivateDirectory(store.root, parts, false)
	if err != nil {
		return nil, err
	}
	defer closeFD(directory)
	return cleanupReadRegularAt(directory, name)
}

func cleanupReadRegularAt(directory int, name string) ([]byte, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) || strings.Contains(name, "/") {
		return nil, errors.New("cleanup store: invalid immutable file name")
	}
	var expected unix.Stat_t
	if err := unix.Fstatat(directory, name, &expected, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if expected.Mode&unix.S_IFMT != unix.S_IFREG || expected.Size < 0 || expected.Size > cleanupMaximumBytes {
		return nil, errors.New("unsafe regular file")
	}
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "cleanup immutable file")
	defer file.Close()
	var actual unix.Stat_t
	if err := unix.Fstat(fd, &actual); err != nil {
		return nil, err
	}
	if actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Dev != expected.Dev || actual.Ino != expected.Ino || actual.Size != expected.Size {
		return nil, errors.New("unsafe regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, cleanupMaximumBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != expected.Size {
		return nil, errors.New("unsafe regular file")
	}
	if err := unix.Fstat(fd, &actual); err != nil {
		return nil, err
	}
	if actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Dev != expected.Dev || actual.Ino != expected.Ino || actual.Size != expected.Size {
		return nil, errors.New("unsafe regular file")
	}
	return data, nil
}
func (store *CleanupStore) writeImmutable(relative string, data []byte) (result error) {
	if int64(len(data)) > cleanupMaximumBytes {
		return errors.New("cleanup store: immutable content exceeds maximum size")
	}
	parts, name, err := cleanupImmutablePath(relative)
	if err != nil {
		return err
	}
	rootFD, err := openAnchoredRoot(store.root)
	if err != nil {
		return err
	}
	rootID, err := privateDirectoryIdentityForFD(rootFD)
	closeErr := unix.Close(rootFD)
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	directory, err := walkPrivateDirectory(store.root, parts, true)
	if err != nil {
		return err
	}
	defer closeFD(directory)
	directoryID, err := privateDirectoryIdentityForFD(directory)
	if err != nil {
		return err
	}
	if _, err := cleanupReadRegularAt(directory, name); err == nil {
		return cleanupVerifyImmutable(directory, name, data, store.root, parts, rootID, directoryID, store.operations)
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}

	operations := store.operations.withDefaults()
	temporaryFD, temporaryName, err := createPrivateTempFile(operations, directory)
	if err != nil {
		return err
	}
	defer func() {
		if temporaryName == "" {
			closeFD(temporaryFD)
			return
		}
		cleanupErr := purgeTemporaryFile(operations, directory, &temporaryFD, &temporaryName)
		if result == nil {
			result = cleanupErr
		} else if cleanupErr != nil {
			result = errors.Join(result, cleanupErr)
		}
	}()
	if err := writeAll(temporaryFD, data); err != nil {
		return fmt.Errorf("cleanup store: write immutable temporary: %w", err)
	}
	if err := unix.Fsync(temporaryFD); err != nil {
		return fmt.Errorf("cleanup store: sync immutable temporary: %w", err)
	}
	temporaryID, err := secureFileIdentityForFD(temporaryFD)
	if err != nil {
		return fmt.Errorf("cleanup store: immutable temporary identity: %w", err)
	}
	if err := errors.Join(
		revalidatePrivateDirectory(store.root, nil, rootID, operations),
		revalidatePrivateDirectory(store.root, parts, directoryID, operations),
		validateSecureFileAt(directory, temporaryName, temporaryID),
	); err != nil {
		return fmt.Errorf("cleanup store: immutable namespace changed before install: %w", err)
	}
	if err := operations.renameatxNp(directory, temporaryName, directory, name, unix.RENAME_EXCL); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("cleanup store: install immutable file: %w", err)
		}
		return cleanupVerifyImmutable(directory, name, data, store.root, parts, rootID, directoryID, operations)
	}
	temporaryName = ""
	if err := operations.close(temporaryFD); err != nil {
		return err
	}
	temporaryFD = -1
	return cleanupVerifyImmutable(directory, name, data, store.root, parts, rootID, directoryID, operations)
}

func cleanupVerifyImmutable(
	directory int,
	name string,
	data []byte,
	root ports.AnchoredRoot,
	parts []string,
	rootID privateDirectoryIdentity,
	directoryID privateDirectoryIdentity,
	operations secureWriterOperations,
) error {
	operations = operations.withDefaults()
	if err := errors.Join(
		revalidatePrivateDirectory(root, nil, rootID, operations),
		revalidatePrivateDirectory(root, parts, directoryID, operations),
	); err != nil {
		return fmt.Errorf("cleanup store: immutable namespace changed before directory sync: %w", err)
	}
	if err := operations.fsync(directory); err != nil {
		return fmt.Errorf("cleanup store: sync immutable directory: %w", err)
	}
	if err := errors.Join(
		revalidatePrivateDirectory(root, nil, rootID, operations),
		revalidatePrivateDirectory(root, parts, directoryID, operations),
	); err != nil {
		return fmt.Errorf("cleanup store: immutable namespace changed after directory sync: %w", err)
	}
	installed, err := cleanupReadRegularAt(directory, name)
	if err != nil {
		return err
	}
	if string(installed) != string(data) {
		return errors.New("cleanup store: immutable installed content changed")
	}
	return nil
}

func cleanupImmutablePath(relative string) ([]string, string, error) {
	components := strings.Split(relative, "/")
	if len(components) < 2 {
		return nil, "", errors.New("cleanup store: invalid immutable path")
	}
	for _, component := range components {
		if component == "" || component == "." || component == ".." || strings.ContainsRune(component, 0) {
			return nil, "", errors.New("cleanup store: invalid immutable path")
		}
	}
	return components[:len(components)-1], components[len(components)-1], nil
}

func cleanupSHA256(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != 71 {
		return false
	}
	_, err := hex.DecodeString(value[7:])
	return err == nil && value == strings.ToLower(value)
}
func cleanupTombstone(t clean.Tombstone) bool {
	_, err := domain.ParseRunID(t.RunID)
	return err == nil && cleanupSHA256(t.PlanHash)
}

func cleanupTombstoneName(t clean.Tombstone) string {
	return t.RunID + "." + strings.TrimPrefix(t.PlanHash, "sha256:") + ".json"
}

func decodeCleanupTombstone(data []byte) (clean.Tombstone, error) {
	var tombstone clean.Tombstone
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&tombstone); err != nil || decoder.Decode(&struct{}{}) != io.EOF || !cleanupTombstone(tombstone) {
		return clean.Tombstone{}, errors.New("cleanup store: corrupt tombstone")
	}
	return tombstone, nil
}
