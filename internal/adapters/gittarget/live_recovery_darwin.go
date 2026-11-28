//go:build darwin && arm64

package gittarget

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

type recoveryProjectLease struct {
	*liveSourceReader
}

func (adapter *LiveSourceAdapter) OpenRecoveryProject(ctx context.Context, root ports.AnchoredRoot) (ports.RecoveryProjectLease, error) {
	reader, err := adapter.openLiveProject(ctx, root)
	if err != nil {
		return nil, err
	}
	if reader.lease == nil {
		return nil, sourceError(ports.LiveSourceRevision, errors.Join(fmt.Errorf("Git source is unavailable"), reader.Close()))
	}
	return recoveryProjectLease{reader}, nil
}

func (project recoveryProjectLease) Observation() ports.ProjectBindingObservation {
	return project.lease.Observation()
}

func (project recoveryProjectLease) OpenRecoverySource(ctx context.Context, recorded ports.RecoverySourceObservation) (ports.RecoverySourceReader, error) {
	if !recorded.Git() || !recorded.Selector().Valid() || project.target.Selector().Valid() {
		return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid recovery source"))
	}
	if _, err := project.RevalidateExecution(ctx); err != nil {
		return nil, err
	}
	if err := project.admit(ctx, recorded.Selector(), &recorded); err != nil {
		return nil, err
	}
	return project.liveSourceReader, nil
}

type stageInventoryEntry struct {
	path, mode string
	oid        ports.GitObjectID
}

func stageInventorySHA256(entries []stageInventoryEntry) string {
	slices.SortFunc(entries, func(a, b stageInventoryEntry) int {
		return cmp.Or(cmp.Compare(a.path, b.path), cmp.Compare(a.mode, b.mode), cmp.Compare(a.oid.String(), b.oid.String()))
	})
	digest := sha256.New()
	_, _ = digest.Write([]byte("mulgae-stage-inventory/v1\x00"))
	for _, entry := range entries {
		_, _ = digest.Write([]byte(entry.path + "\x00" + entry.mode + "\x00" + entry.oid.String() + "\x00"))
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil))
}

func (reader *liveSourceReader) stageHead(ctx context.Context) (ports.GitObjectID, bool, error) {
	head, err := reader.resolve(ctx, "HEAD")
	if err == nil {
		return head, false, nil
	}
	directHead := func() (string, error) {
		result, readErr := reader.run(ctx, "symbolic-ref", "--quiet", "--no-recurse", "HEAD")
		ref := strings.TrimSuffix(string(result.Stdout), "\n")
		if readErr != nil || !strings.HasPrefix(ref, "refs/heads/") || strings.ContainsAny(ref, "\x00\r\n") {
			return "", err
		}
		if _, readErr := reader.run(ctx, "check-ref-format", ref); readErr != nil {
			return "", err
		}
		return ref, nil
	}
	ref, directErr := directHead()
	if directErr != nil {
		return head, false, directErr
	}
	// show-ref --exists requires Git 2.43 or later. Verified with Apple Git 2.54.
	_, missingErr := reader.run(ctx, "show-ref", "--exists", ref)
	var exit *exec.ExitError
	if !errors.As(missingErr, &exit) || exit.ExitCode() != 2 {
		return head, false, err
	}
	if current, confirmErr := directHead(); confirmErr != nil || current != ref {
		return head, false, err
	}
	_, missingErr = reader.run(ctx, "show-ref", "--exists", ref)
	if !errors.As(missingErr, &exit) || exit.ExitCode() != 2 {
		return head, false, err
	}
	return head, true, nil
}

func (reader *liveSourceReader) rawFirstParent(ctx context.Context, head ports.GitObjectID) (ports.GitObjectID, error) {
	var first ports.GitObjectID
	object, err := reader.run(ctx, "cat-file", "commit", head.String())
	if err != nil {
		return first, sourceError(ports.LiveSourceRevision, err)
	}
	header, _, ok := bytes.Cut(object.Stdout, []byte("\n\n"))
	lines := bytes.Split(header, []byte("\n"))
	tree, treeErr := ports.ParseGitObjectID(strings.TrimPrefix(string(lines[0]), "tree "))
	if !ok || treeErr != nil || !tree.Valid() || !bytes.HasPrefix(lines[0], []byte("tree ")) {
		return first, sourceError(ports.LiveSourceRevision, fmt.Errorf("invalid commit header"))
	}
	for _, line := range lines[1:] {
		token, parent := bytes.CutPrefix(line, []byte("parent "))
		if !parent {
			continue
		}
		oid, err := ports.ParseGitObjectID(string(token))
		if err != nil {
			return first, sourceError(ports.LiveSourceRevision, err)
		}
		if !first.Valid() {
			first = oid
		}
	}
	return first, nil
}

func (reader *liveSourceReader) resolveLiveObjects(ctx context.Context, selector ports.LiveSourceSelector, recorded *ports.RecoverySourceObservation) (base, head ports.GitObjectID, empty bool, err error) {
	if recorded != nil {
		base, head, empty = recorded.Base(), recorded.Head(), recorded.EmptyBase()
		reader.leftOID = recorded.Left()
		if selector.Scope() == domain.LiveSourceCommit {
			first, readErr := reader.rawFirstParent(ctx, head)
			if readErr != nil {
				return base, head, empty, readErr
			}
			if first != base || empty == first.Valid() {
				return base, head, empty, sourceError(ports.LiveSourceRevision, fmt.Errorf("recorded first parent does not match commit"))
			}
		}
		return base, head, empty, nil
	}
	switch selector.Scope() {
	case domain.LiveSourceHead:
		head, err = reader.resolve(ctx, "HEAD")
	case domain.LiveSourceCommit:
		head, err = reader.resolve(ctx, selector.Value())
		if err == nil {
			base, err = reader.rawFirstParent(ctx, head)
			empty = !base.Valid()
		}
	case domain.LiveSourceDiff:
		left, right, operator := selector.RangeOperands()
		base, err = reader.resolve(ctx, left)
		if err != nil {
			return base, head, false, err
		}
		reader.leftOID = base
		head, err = reader.resolve(ctx, right)
		if err != nil || operator != "..." {
			return base, head, false, err
		}
		result, mergeErr := reader.run(ctx, "merge-base", base.String(), head.String())
		if mergeErr != nil {
			return base, head, false, sourceError(ports.LiveSourceNoMergeBase, mergeErr)
		}
		base, err = parseObjectID(result.Stdout, "merge base")
	}
	return base, head, empty, err
}

func (reader *liveSourceReader) ObserveRecoverySource(ctx context.Context) (ports.RecoverySourceObservation, error) {
	var zero ports.RecoverySourceObservation
	if _, err := reader.RevalidateExecution(ctx); err != nil {
		return zero, err
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	target := reader.target
	if target.Selector().Scope() == domain.LiveSourceWorkspace {
		if reader.lease == nil {
			return ports.NewWorkspaceRecoveryObservation(false, 0), nil
		}
		count, err := reader.observeWorkspaceCount(ctx)
		if err != nil {
			return zero, err
		}
		if err := reader.admitExecutionGitConfig(ctx); err != nil {
			return zero, err
		}
		return ports.NewWorkspaceRecoveryObservation(true, count), nil
	}
	objects := make(map[string]string)
	for _, id := range []ports.GitObjectID{target.Base(), target.Head(), reader.leftOID} {
		if id.Valid() {
			objects[id.String()] = "commit"
		}
	}
	addBlobs := func(entries map[string]ports.GitObjectID) {
		for _, oid := range entries {
			objects[oid.String()] = "blob"
		}
	}
	var observation ports.RecoverySourceObservation
	if target.Selector().Scope() == domain.LiveSourceStage {
		head, unborn, err := reader.stageHead(ctx)
		if err != nil {
			return zero, err
		}
		entries, digest, err := reader.stageEntries(ctx, nil, true)
		if err != nil {
			return zero, err
		}
		if head != target.Base() || unborn != target.EmptyBase() || digest != reader.stageInventory {
			return zero, sourceError(ports.LiveSourceInvalid, fmt.Errorf("stage source changed during admission"))
		}
		addBlobs(entries)
		observation, err = ports.NewStageRecoveryObservation(head, digest)
		if err != nil {
			return zero, err
		}
	} else {
		entries, err := reader.readTreeEntries(ctx, target.Head(), nil)
		if err != nil {
			return zero, err
		}
		addBlobs(entries)
		observation, err = ports.NewGitRecoveryObservation(target, reader.leftOID)
		if err != nil {
			return zero, err
		}
	}
	if target.Base().Valid() {
		entries, err := reader.readTreeEntries(ctx, target.Base(), nil)
		if err != nil {
			return zero, err
		}
		addBlobs(entries)
	}
	if reader.leftOID.Valid() && reader.leftOID != target.Base() && reader.leftOID != target.Head() {
		if _, err := reader.readTreeEntries(ctx, reader.leftOID, nil); err != nil {
			return zero, err
		}
	}
	if err := reader.verifyObjects(ctx, objects); err != nil {
		return zero, err
	}
	return observation, nil
}

func (reader *liveSourceReader) verifyObjects(ctx context.Context, objects map[string]string) error {
	ids := make([]string, 0, len(objects))
	for id := range objects {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for batch := range slices.Chunk(ids, 1024) {
		input := []byte(strings.Join(batch, "\n") + "\n")
		result, err := reader.runWithInput(ctx, input, "cat-file", "--batch-check=%(objectname) %(objecttype)")
		if err != nil {
			return sourceError(ports.LiveSourceUnavailable, err)
		}
		lines := strings.Split(strings.TrimSuffix(string(result.Stdout), "\n"), "\n")
		if len(lines) != len(batch) {
			return sourceError(ports.LiveSourceUnavailable, fmt.Errorf("unexpected Git object inventory"))
		}
		for i, id := range batch {
			if lines[i] != id+" "+objects[id] {
				return sourceError(ports.LiveSourceUnavailable, fmt.Errorf("required Git object unavailable"))
			}
		}
	}
	return nil
}

func (reader *liveSourceReader) observeWorkspaceCount(ctx context.Context) (uint64, error) {
	result, err := reader.run(ctx, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=all", "--")
	if err != nil {
		return 0, sourceError(ports.LiveSourceUnavailable, err)
	}
	if len(result.Stderr) != 0 {
		return 0, sourceError(ports.LiveSourceUnavailable, fmt.Errorf("Git workspace status emitted diagnostics"))
	}
	fields, err := liveNULFields(result.Stdout)
	if err != nil {
		return 0, err
	}
	counted := make(map[string]struct{}, len(fields))
	for _, record := range fields {
		if len(record) < 4 || record[2] != ' ' {
			return 0, sourceError(ports.LiveSourceInvalid, fmt.Errorf("malformed Git status"))
		}
		x, y, name := record[0], record[1], record[3:]
		unmerged := slices.Contains([]string{"DD", "AU", "UD", "UA", "DU", "AA", "UU"}, record[:2])
		if !unmerged && record[:2] != "??" &&
			(!strings.ContainsRune(" MTAD", rune(x)) || !strings.ContainsRune(" MTAD", rune(y)) || record[:2] == "  ") {
			return 0, sourceError(ports.LiveSourceInvalid, fmt.Errorf("unsupported Git status"))
		}
		if y == ' ' || reader.excluded(name) || strings.HasSuffix(name, "/") {
			continue
		}
		path, err := livePath(name)
		if err != nil {
			return 0, err
		}
		mayBeDeleted := y == 'D' || unmerged && x == 'D'
		if err := reader.verifyWorkspaceCountedPath(path, mayBeDeleted); err != nil {
			return 0, sourceError(ports.LiveSourceUnsafe, err)
		}
		counted[name] = struct{}{}
	}
	return uint64(len(counted)), nil
}

func (reader *liveSourceReader) verifyWorkspaceCountedPath(path ports.SafeRelativePath, mayBeDeleted bool) error {
	var firstParent, secondParent unix.Stat_t
	fd, err := reader.openPathWithParent(path.String(), false, &firstParent)
	if mayBeDeleted && errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var initial, reopened unix.Stat_t
	if err := unix.Fstat(fd, &initial); err != nil {
		return err
	}
	kind := initial.Mode & unix.S_IFMT
	if kind != unix.S_IFREG && !(mayBeDeleted && kind == unix.S_IFDIR) {
		return errLiveNotRegular
	}
	if reader.beforeReadReopen != nil {
		reader.beforeReadReopen()
	}
	current, err := reader.openPathWithParent(path.String(), kind == unix.S_IFDIR, &secondParent)
	if err != nil {
		return err
	}
	defer unix.Close(current)
	if err := unix.Fstat(current, &reopened); err != nil {
		return err
	}
	if !sameNamespaceFile(initial, reopened) || !sameNamespaceFile(firstParent, secondParent) {
		return fmt.Errorf("workspace status path changed")
	}
	return nil
}
