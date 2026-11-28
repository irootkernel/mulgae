//go:build darwin && arm64

package gittarget

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var errLiveDirectory = errors.New("source path is a directory")
var errLiveNotRegular = errors.New("source path is not a regular file")

// LiveSourceAdapter opens original sources without materializing copies.
type LiveSourceAdapter struct {
	runner         Runner
	protectedRoots []ports.AnchoredRoot
}

func NewLiveSourceAdapter(runner Runner, protectedRoots []ports.AnchoredRoot) (*LiveSourceAdapter, error) {
	if runner == nil {
		return nil, fmt.Errorf("live source: runner is required")
	}
	resolvedRoots := make([]ports.AnchoredRoot, 0, len(protectedRoots))
	for _, root := range protectedRoots {
		if !root.Valid() {
			return nil, fmt.Errorf("live source: invalid protected root")
		}
		canonical, err := filepath.EvalSymlinks(root.String())
		if err != nil {
			return nil, sourceError(ports.LiveSourceUnsafe, err)
		}
		source, directory, err := openCanonicalRepositoryRoot(canonical)
		if err != nil {
			return nil, sourceError(ports.LiveSourceUnsafe, err)
		}
		var stat unix.Stat_t
		err = unix.Fstat(int(directory.file.Fd()), &stat)
		var resolved ports.AnchoredRoot
		if err == nil {
			resolved, err = bindingDescriptorRoot(directory.file, stat)
		}
		if err = errors.Join(err, source.close()); err != nil {
			return nil, sourceError(ports.LiveSourceUnsafe, err)
		}
		resolvedRoots = append(resolvedRoots, resolved)
	}
	return &LiveSourceAdapter{runner: runner, protectedRoots: resolvedRoots}, nil
}

var _ ports.LiveSourceOpener = (*LiveSourceAdapter)(nil)

// retainedInventory is one fixed commit-side path-to-OID inventory, bound to
// the immutable commit whose tree it was listed from.
type retainedInventory struct {
	object  ports.GitObjectID
	entries map[string]ports.GitObjectID
}

// executionConfigDigest identifies the bytes behind one last successful
// execution-config parse.
type executionConfigDigest [sha256.Size]byte

type liveSourceReader struct {
	mu             sync.Mutex
	runner         Runner
	root           ports.AnchoredRoot
	target         ports.LiveSourceTarget
	stageInventory string
	leftOID        ports.GitObjectID
	lease          ports.ProjectBindingLease
	source         *canonicalRepositorySource
	rootDir        *canonicalMetadataDirectory
	gitDir         ports.AnchoredRoot
	protectedRoots []ports.AnchoredRoot
	closed         bool
	// Reader-local retention, guarded by mu and cleared by Close: the fixed
	// commit-side inventories already admitted for the selector, the
	// admission-time workspace and index path inventories used to distinguish
	// real drift on admitted paths from untrusted provider citation faults, and
	// the last successful execution-config parse digest per config file.
	// Nothing is shared across readers or processes.
	inventories                 map[domain.LiveSourceSide]retainedInventory
	admittedWorkspace           map[string]struct{}
	admittedWorkspaceFolded     map[string][]string
	admittedWorkspaceDirs       map[string]struct{}
	admittedWorkspaceDirsFolded map[string][]string
	admittedIndex               map[string]struct{}
	configDigests               map[string]executionConfigDigest
	// readExecutionConfig reads one execution config file through the
	// descriptor-verified metadata walk. The field only lets in-package tests
	// observe the read; production always uses readCanonicalGitMetadata.
	readExecutionConfig func(string) ([]byte, error)
	// beforeReadReopen runs in-package test instrumentation before checking
	// stability with a fresh descriptor traversal. Production leaves it nil.
	beforeReadReopen func()
}

func (adapter *LiveSourceAdapter) OpenLiveSource(ctx context.Context, root ports.AnchoredRoot, selector ports.LiveSourceSelector) (ports.LiveSourceReader, error) {
	if !selector.Valid() {
		return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid source selector"))
	}
	reader, err := adapter.openLiveProject(ctx, root)
	if err != nil {
		return nil, err
	}
	if reader.lease == nil && selector.Scope() != domain.LiveSourceWorkspace {
		return nil, sourceError(ports.LiveSourceRevision, errors.Join(fmt.Errorf("Git source is unavailable"), reader.Close()))
	}
	if reader.lease != nil && selector.Scope() == domain.LiveSourceWorkspace {
		if _, err := reader.RevalidateExecution(ctx); err != nil {
			return nil, errors.Join(err, reader.Close())
		}
	}
	if err := reader.admit(ctx, selector, nil); err != nil {
		return nil, errors.Join(err, reader.Close())
	}
	return reader, nil
}

func (adapter *LiveSourceAdapter) openLiveProject(ctx context.Context, root ports.AnchoredRoot) (*liveSourceReader, error) {
	if adapter == nil || ctx == nil || !root.Valid() {
		return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid source request"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(root.String())
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnsafe, err)
	}
	root, err = ports.NewAnchoredRoot(canonical)
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnsafe, err)
	}
	reader := &liveSourceReader{runner: adapter.runner, root: root, protectedRoots: adapter.protectedRoots, readExecutionConfig: readCanonicalGitMetadata}
	reader.source, reader.rootDir, err = openCanonicalRepositoryRoot(root.String())
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnsafe, err)
	}
	fail := func(code ports.LiveSourceErrorCode, cause error) (*liveSourceReader, error) {
		return nil, sourceError(code, errors.Join(cause, reader.Close()))
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(int(reader.rootDir.file.Fd()), &rootStat); err != nil {
		return fail(ports.LiveSourceUnsafe, err)
	}
	reader.root, err = bindingDescriptorRoot(reader.rootDir.file, rootStat)
	if err != nil {
		return fail(ports.LiveSourceUnsafe, err)
	}
	root = reader.root
	if reader.protectedPath(root.String()) {
		return fail(ports.LiveSourceUnsafe, fmt.Errorf("protected source root"))
	}
	_, gitErr := os.Lstat(filepath.Join(root.String(), ".git"))
	if gitErr == nil {
		reader.lease, err = (ProjectBindingObserver{}).ObserveProjectBinding(ctx, root)
		if err != nil {
			return fail(ports.LiveSourceUnsafe, err)
		}
		observation := reader.lease.Observation()
		reader.gitDir = observation.GitDirectory
		if reader.protectedPath(reader.gitDir.String()) || reader.protectedPath(observation.CommonDirectory.String()) {
			return fail(ports.LiveSourceUnsafe, fmt.Errorf("protected Git directory"))
		}
		if err := reader.checkGitMetadata(); err != nil {
			return fail(ports.LiveSourceUnsafe, err)
		}
	} else if !os.IsNotExist(gitErr) {
		return fail(ports.LiveSourceUnsafe, gitErr)
	}
	if err := reader.revalidate(ctx); err != nil {
		_ = reader.Close()
		return nil, err
	}
	return reader, nil
}

func (reader *liveSourceReader) Root() ports.AnchoredRoot       { return reader.root }
func (reader *liveSourceReader) Target() ports.LiveSourceTarget { return reader.target }

func (reader *liveSourceReader) RevalidateExecution(ctx context.Context) (ports.ProjectBindingObservation, error) {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if ctx == nil {
		return ports.ProjectBindingObservation{}, sourceError(ports.LiveSourceInvalid, fmt.Errorf("nil execution context"))
	}
	if err := reader.revalidate(ctx); err != nil {
		return ports.ProjectBindingObservation{}, err
	}
	if reader.lease != nil {
		if err := reader.checkGitMetadata(); err != nil {
			return ports.ProjectBindingObservation{}, err
		}
		if err := reader.admitExecutionGitConfig(ctx); err != nil {
			return ports.ProjectBindingObservation{}, err
		}
		return reader.lease.Observation(), nil
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(reader.rootDir.file.Fd()), &stat); err != nil {
		return ports.ProjectBindingObservation{}, sourceError(ports.LiveSourceUnsafe, err)
	}
	return ports.ProjectBindingObservation{Root: reader.root, RootIdentity: ports.ProjectDirectoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino, BirthSeconds: stat.Btim.Sec, BirthNanoseconds: stat.Btim.Nsec}}, nil
}

func (reader *liveSourceReader) revalidate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if reader.closed {
		return sourceError(ports.LiveSourceUnavailable, fmt.Errorf("source reader is closed"))
	}
	// Capture's directory verifier also pins mtime/size. Live reads bind the
	// namespace and descriptor, allowing ordinary directory-content changes.
	var stat unix.Stat_t
	if err := unix.Fstat(int(reader.rootDir.file.Fd()), &stat); err != nil {
		return sourceError(ports.LiveSourceUnsafe, err)
	}
	actual := canonicalMetadataIdentityForStat(&stat)
	if !reader.rootDir.identity.sameLocation(actual) || reader.rootDir.identity.generation != actual.generation ||
		stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 {
		return sourceError(ports.LiveSourceUnsafe, fmt.Errorf("source root changed"))
	}
	root, err := bindingDescriptorRoot(reader.rootDir.file, stat)
	if err != nil || root != reader.root {
		return sourceError(ports.LiveSourceUnsafe, fmt.Errorf("source root namespace changed"))
	}
	if reader.lease != nil {
		if err := reader.lease.Revalidate(ctx); err != nil {
			return sourceError(ports.LiveSourceUnsafe, err)
		}
	}
	return nil
}

func (reader *liveSourceReader) checkGitMetadata() error {
	// Git reads original local configuration. Admit regular local files, and
	// override executable-bearing policies on every invocation. This check
	// rejects config replacement by an unsafe path without freezing its bytes.
	for _, path := range []string{
		filepath.Join(reader.lease.Observation().CommonDirectory.String(), "config"),
		filepath.Join(reader.gitDir.String(), "config.worktree"),
	} {
		if _, err := readCanonicalGitMetadata(path); err != nil && !os.IsNotExist(err) {
			return sourceError(ports.LiveSourceUnsafe, err)
		}
	}
	// Alternate databases escape the admitted Git binding, including chained
	// stores. Reject them rather than authorizing additional source locations.
	alternates := filepath.Join(reader.lease.Observation().CommonDirectory.String(), "objects", "info", "alternates")
	if _, err := readCanonicalGitMetadata(alternates); !os.IsNotExist(err) {
		if err == nil {
			err = fmt.Errorf("alternate object databases are unsupported")
		}
		return sourceError(ports.LiveSourceUnsafe, err)
	}
	return nil
}

func (reader *liveSourceReader) admitExecutionGitConfig(ctx context.Context) error {
	for _, path := range []string{
		filepath.Join(reader.lease.Observation().CommonDirectory.String(), "config"),
		filepath.Join(reader.gitDir.String(), "config.worktree"),
	} {
		data, err := reader.readExecutionConfig(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return sourceError(ports.LiveSourceUnsafe, err)
		}
		// Skip parsing only when freshly verified bytes match the retained
		// last successful digest; otherwise parse, and replace that digest
		// only on success. Failures are never cached.
		digest := executionConfigDigest(sha256.Sum256(data))
		if reader.configDigests[path] == digest {
			continue
		}
		// Parse descriptor-verified bytes through stdin, without discovering a
		// repository or loading includes. Never reopen an untrusted config path
		// in the Git child or interpret its contents as a shell command.
		result, err := reader.runner.Run(ctx, Command{Dir: "/", Args: []string{
			"config", "--file", "-", "--no-includes", "--null", "--name-only", "--list",
		}, metadataInput: data})
		if err != nil {
			return sourceError(ports.LiveSourceUnsafe, err)
		}
		for _, key := range strings.Split(string(result.Stdout), "\x00") {
			if key != "" && !safeExecutionGitConfigKey(strings.ToLower(key)) {
				return sourceError(ports.LiveSourceUnsafe, fmt.Errorf("unsupported provider Git configuration"))
			}
		}
		if reader.configDigests == nil {
			reader.configDigests = make(map[string]executionConfigDigest)
		}
		reader.configDigests[path] = digest
	}
	return nil
}

func safeExecutionGitConfigKey(key string) bool {
	switch key {
	case "core.repositoryformatversion", "core.filemode", "core.bare", "core.worktree", "core.logallrefupdates",
		"core.ignorecase", "core.precomposeunicode", "core.symlinks", "core.protecthfs", "core.protectntfs",
		"core.sparsecheckout", "core.sparsecheckoutcone", "index.sparse",
		"extensions.objectformat", "extensions.worktreeconfig", "user.name", "user.email",
		"core.fsmonitor", "core.hookspath":
		return true
	}
	section, rest, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}
	last := strings.LastIndex(rest, ".")
	if last <= 0 {
		return false
	}
	field := rest[last+1:]
	return section == "remote" && (field == "url" || field == "fetch") ||
		section == "branch" && (field == "remote" || field == "merge")
}

func (reader *liveSourceReader) run(ctx context.Context, args ...string) (Result, error) {
	return reader.runWithInput(ctx, nil, args...)
}

func (reader *liveSourceReader) runWithInput(ctx context.Context, input []byte, args ...string) (Result, error) {
	if err := reader.revalidate(ctx); err != nil {
		return Result{}, err
	}
	if err := reader.checkGitMetadata(); err != nil {
		return Result{}, err
	}
	prefix := []string{"--no-pager", "--literal-pathspecs", "--git-dir=" + reader.gitDir.String(), "--work-tree=" + reader.root.String()}
	for _, setting := range []string{
		"core.hooksPath=/dev/null", "core.fsmonitor=false", "core.untrackedCache=false",
		"core.attributesFile=/dev/null", "core.excludesFile=/dev/null", "core.bare=false",
		"gc.auto=0", "maintenance.auto=false", "protocol.allow=never", "diff.external=", "diff.renames=true", "color.ui=false",
	} {
		prefix = append(prefix, "-c", setting)
	}
	command := Command{Dir: reader.root.String(), Args: append(prefix, args...), metadataInput: input}
	switch args[0] {
	case "cat-file", "ls-files", "ls-tree", "diff", "diff-tree", "status":
		command = command.withSourceSizedStdout()
	}
	command.noSubprocesses = args[0] == "status"
	result, err := reader.runner.Run(ctx, command)
	if checkErr := reader.revalidate(ctx); checkErr != nil {
		return Result{}, checkErr
	}
	return result, err
}

func (reader *liveSourceReader) resolve(ctx context.Context, revision string) (ports.GitObjectID, error) {
	result, err := reader.run(ctx, "rev-parse", "--verify", "--end-of-options", revision+"^{commit}")
	if err != nil {
		return ports.GitObjectID{}, sourceError(ports.LiveSourceRevision, err)
	}
	oid, err := parseObjectID(result.Stdout, "commit")
	if err != nil {
		return ports.GitObjectID{}, sourceError(ports.LiveSourceRevision, err)
	}
	return oid, nil
}

func (reader *liveSourceReader) admit(ctx context.Context, selector ports.LiveSourceSelector, recorded *ports.RecoverySourceObservation) error {
	var base, head ports.GitObjectID
	var changes []ports.LiveSourceChange
	emptyBase := false
	var err error
	switch selector.Scope() {
	case domain.LiveSourceWorkspace:
		reader.target, err = ports.NewLiveSourceTarget(selector, base, head, false, nil)
		if err != nil {
			return sourceError(ports.LiveSourceInvalid, err)
		}
		paths, listErr := reader.list(ctx, domain.LiveSourceWorktree)
		if listErr != nil {
			return listErr
		}
		reader.admittedWorkspace = make(map[string]struct{}, len(paths))
		reader.admittedWorkspaceFolded = make(map[string][]string, len(paths))
		reader.admittedWorkspaceDirs = make(map[string]struct{})
		reader.admittedWorkspaceDirsFolded = make(map[string][]string)
		for _, path := range paths {
			changes = append(changes, ports.LiveSourceChange{Kind: "included", After: path})
			p := path.String()
			reader.admittedWorkspace[p] = struct{}{}
			foldedFile := liveFoldPath(p)
			reader.admittedWorkspaceFolded[foldedFile] = appendUniqueString(reader.admittedWorkspaceFolded[foldedFile], p)
			for dir := p; ; {
				slash := strings.LastIndexByte(dir, '/')
				if slash <= 0 {
					break
				}
				dir = dir[:slash]
				if _, seen := reader.admittedWorkspaceDirs[dir]; seen {
					break
				}
				reader.admittedWorkspaceDirs[dir] = struct{}{}
				foldedDir := liveFoldPath(dir)
				reader.admittedWorkspaceDirsFolded[foldedDir] = appendUniqueString(reader.admittedWorkspaceDirsFolded[foldedDir], dir)
			}
		}
	case domain.LiveSourceStage:
		_, inventory, indexErr := reader.stageEntries(ctx, nil, true)
		if indexErr != nil {
			return indexErr
		}
		reader.stageInventory = inventory
		base, emptyBase, err = reader.stageHead(ctx)
		if err != nil {
			return err
		}
	case domain.LiveSourceHead, domain.LiveSourceCommit, domain.LiveSourceDiff:
		base, head, emptyBase, err = reader.resolveLiveObjects(ctx, selector, recorded)
		if err != nil {
			return err
		}
	}
	reader.target, err = ports.NewLiveSourceTarget(selector, base, head, emptyBase, changes)
	if err != nil {
		return sourceError(ports.LiveSourceInvalid, err)
	}
	if selector.Scope() != domain.LiveSourceWorkspace {
		afterSide := domain.LiveSourceAfter
		if selector.Scope() == domain.LiveSourceStage {
			afterSide = domain.LiveSourceIndex
		}
		after, err := reader.list(ctx, afterSide)
		if err != nil {
			return err
		}
		if selector.Scope() == domain.LiveSourceStage {
			reader.admittedIndex = make(map[string]struct{}, len(after))
			for _, path := range after {
				reader.admittedIndex[path.String()] = struct{}{}
			}
		}
		if selector.Scope() == domain.LiveSourceHead {
			for _, path := range after {
				changes = append(changes, ports.LiveSourceChange{Kind: "included", After: path})
			}
		} else {
			if !emptyBase {
				if _, err := reader.list(ctx, domain.LiveSourceBefore); err != nil {
					return err
				}
			}
			changes, err = reader.changedPaths(ctx)
			if err != nil {
				return err
			}
		}
		target, targetErr := ports.NewLiveSourceTarget(selector, base, head, emptyBase, changes)
		if targetErr != nil {
			return sourceError(ports.LiveSourceInvalid, targetErr)
		}
		reader.target = target
	}
	return err
}

func (reader *liveSourceReader) changedPaths(ctx context.Context) ([]ports.LiveSourceChange, error) {
	args := []string{"diff", "--name-status", "-z", "--find-renames=50%", "-l0", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", "--no-relative"}
	switch {
	case reader.target.Selector().Scope() == domain.LiveSourceStage:
		args = append(args, "--cached")
		if !reader.target.EmptyBase() {
			args = append(args, reader.target.Base().String())
		}
	case reader.target.EmptyBase():
		paths, err := reader.list(ctx, domain.LiveSourceAfter)
		if err != nil {
			return nil, err
		}
		changes := make([]ports.LiveSourceChange, 0, len(paths))
		for _, path := range paths {
			changes = append(changes, ports.LiveSourceChange{Kind: "added", After: path})
		}
		return changes, nil
	default:
		args = append(args, reader.target.Base().String(), reader.target.Head().String())
	}
	args = append(args, "--")
	result, err := reader.run(ctx, args...)
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnavailable, err)
	}
	fields, err := liveNULFields(result.Stdout)
	if err != nil {
		return nil, err
	}
	var changes []ports.LiveSourceChange
	for i := 0; i < len(fields); {
		status := fields[i]
		i++
		if status == "" || i >= len(fields) {
			return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid change record"))
		}
		first, err := livePath(fields[i])
		if err != nil {
			return nil, err
		}
		i++
		change := ports.LiveSourceChange{}
		switch status[0] {
		case 'A':
			change = ports.LiveSourceChange{Kind: "added", After: first}
		case 'D':
			change = ports.LiveSourceChange{Kind: "deleted", Before: first}
		case 'M', 'T':
			change = ports.LiveSourceChange{Kind: "modified", Before: first, After: first}
		case 'R':
			if i >= len(fields) {
				return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("missing rename destination"))
			}
			second, err := livePath(fields[i])
			if err != nil {
				return nil, err
			}
			i++
			change = ports.LiveSourceChange{Kind: "renamed", Before: first, After: second}
		default:
			return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("unsupported change record"))
		}
		beforeExcluded := !change.Before.Valid() || reader.excluded(change.Before.String())
		afterExcluded := !change.After.Valid() || reader.excluded(change.After.String())
		if beforeExcluded && afterExcluded {
			continue
		}
		if change.Kind == "renamed" {
			if beforeExcluded {
				change = ports.LiveSourceChange{Kind: "added", After: change.After}
			} else if afterExcluded {
				change = ports.LiveSourceChange{Kind: "deleted", Before: change.Before}
			}
		}
		changes = append(changes, change)
	}
	return changes, nil
}

func (reader *liveSourceReader) List(ctx context.Context, side domain.LiveSourceSide) ([]ports.SafeRelativePath, error) {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if err := reader.revalidate(ctx); err != nil {
		return nil, err
	}
	paths, err := reader.list(ctx, side)
	if err != nil {
		return nil, err
	}
	if err := reader.revalidate(ctx); err != nil {
		return nil, err
	}
	return paths, nil
}

func (reader *liveSourceReader) list(ctx context.Context, side domain.LiveSourceSide) ([]ports.SafeRelativePath, error) {
	if side == domain.LiveSourceWorktree && reader.target.Selector().Scope() == domain.LiveSourceWorkspace {
		if reader.lease == nil {
			return reader.workspacePaths(ctx)
		}
		result, err := reader.run(ctx, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--")
		if err != nil {
			return nil, sourceError(ports.LiveSourceUnavailable, err)
		}
		fields, err := liveNULFields(result.Stdout)
		if err != nil {
			return nil, err
		}
		paths := make(map[string]ports.GitObjectID)
		for _, value := range fields {
			if reader.excluded(value) {
				continue
			}
			if strings.HasSuffix(value, "/") {
				continue // Git lists an untracked nested repository as a directory.
			}
			path, err := livePath(value)
			if err != nil {
				return nil, err
			}
			fd, err := reader.openRegular(path)
			if os.IsNotExist(err) || errors.Is(err, errLiveDirectory) {
				continue // Tracked deletions have no current workspace file.
			}
			if err != nil {
				return nil, sourceError(ports.LiveSourceUnsafe, err)
			}
			_ = unix.Close(fd)
			paths[value] = ports.GitObjectID{}
		}
		return liveSortedPaths(paths)
	}
	entries, err := reader.entries(ctx, side, nil)
	if err != nil {
		return nil, err
	}
	return liveSortedPaths(entries)
}

// entries returns the fixed commit-side path-to-OID inventory of one side.
// The retained inventory of an already listed side is reused after the same
// root and Git metadata checks that run() applies around a fresh command, so
// metadata rejection keeps its position ahead of inventory use. Callers must
// not mutate the returned map: the reader retains it for later reuse.
func (reader *liveSourceReader) entries(ctx context.Context, side domain.LiveSourceSide, path *ports.SafeRelativePath) (map[string]ports.GitObjectID, error) {
	scope := reader.target.Selector().Scope()
	if side == domain.LiveSourceIndex && scope == domain.LiveSourceStage {
		return reader.index(ctx, path)
	}
	var oid ports.GitObjectID
	switch {
	case side == domain.LiveSourceBefore && (scope == domain.LiveSourceStage || scope == domain.LiveSourceCommit || scope == domain.LiveSourceDiff):
		if reader.target.EmptyBase() {
			return map[string]ports.GitObjectID{}, nil
		}
		oid = reader.target.Base()
	case side == domain.LiveSourceAfter && (scope == domain.LiveSourceHead || scope == domain.LiveSourceCommit || scope == domain.LiveSourceDiff):
		oid = reader.target.Head()
	default:
		return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("side is unavailable for selector"))
	}
	if retained, ok := reader.inventories[side]; ok && retained.object == oid {
		if err := reader.revalidate(ctx); err != nil {
			return nil, err
		}
		if err := reader.checkGitMetadata(); err != nil {
			return nil, err
		}
		return retained.entries, nil
	}
	entries, err := reader.readTreeEntries(ctx, oid, path)
	if err != nil {
		return nil, err
	}
	if path == nil {
		if reader.inventories == nil {
			reader.inventories = make(map[domain.LiveSourceSide]retainedInventory)
		}
		reader.inventories[side] = retainedInventory{object: oid, entries: entries}
	}
	return entries, nil
}

func (reader *liveSourceReader) readTreeEntries(ctx context.Context, oid ports.GitObjectID, path *ports.SafeRelativePath) (map[string]ports.GitObjectID, error) {
	args := []string{"ls-tree", "-r", "-z", "--full-tree", oid.String()}
	if path != nil {
		args = append(args, "--", path.String())
	}
	result, err := reader.run(ctx, args...)
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnavailable, err)
	}
	return liveObjectEntries(result.Stdout, false, reader.excluded)
}

func (reader *liveSourceReader) index(ctx context.Context, path *ports.SafeRelativePath) (map[string]ports.GitObjectID, error) {
	entries, _, err := reader.stageEntries(ctx, path, false)
	return entries, err
}

func (reader *liveSourceReader) stageEntries(ctx context.Context, path *ports.SafeRelativePath, observe bool) (map[string]ports.GitObjectID, string, error) {
	args := []string{"ls-files", "--stage", "-z", "--"}
	if path != nil {
		args = append(args, path.String())
	}
	result, err := reader.run(ctx, args...)
	if err != nil {
		return nil, "", sourceError(ports.LiveSourceUnavailable, err)
	}
	var inventory []stageInventoryEntry
	var collect func(stageInventoryEntry)
	if observe {
		collect = func(entry stageInventoryEntry) { inventory = append(inventory, entry) }
	}
	entries, err := parseLiveObjectEntries(result.Stdout, true, reader.excluded, collect)
	if err != nil || !observe {
		return entries, "", err
	}
	return entries, stageInventorySHA256(inventory), nil
}

func liveObjectEntries(data []byte, index bool, excluded func(string) bool) (map[string]ports.GitObjectID, error) {
	return parseLiveObjectEntries(data, index, excluded, nil)
}

func parseLiveObjectEntries(data []byte, index bool, excluded func(string) bool, collect func(stageInventoryEntry)) (map[string]ports.GitObjectID, error) {
	fields, err := liveNULFields(data)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]ports.GitObjectID)
	for _, entry := range fields {
		metadata, value, ok := strings.Cut(entry, "\t")
		parts := strings.Fields(metadata)
		if !ok || len(parts) != 3 {
			return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid object inventory"))
		}
		if index && parts[2] != "0" {
			return nil, sourceError(ports.LiveSourceConflict, fmt.Errorf("index has unmerged entries"))
		}
		if collect != nil {
			oid, err := ports.ParseGitObjectID(parts[1])
			if err != nil || value == "" {
				return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid stage inventory row"))
			}
			collect(stageInventoryEntry{path: value, mode: parts[0], oid: oid})
		}
		if excluded(value) || parts[0] == "160000" {
			continue
		}
		if parts[0] != "100644" && parts[0] != "100755" || !index && parts[1] != "blob" {
			return nil, sourceError(ports.LiveSourceUnsafe, fmt.Errorf("selected path is not a regular blob"))
		}
		if _, err := livePath(value); err != nil {
			return nil, err
		}
		oidValue := parts[2]
		if index {
			oidValue = parts[1]
		}
		oid, err := ports.ParseGitObjectID(oidValue)
		if err != nil {
			return nil, sourceError(ports.LiveSourceInvalid, err)
		}
		if _, exists := entries[value]; exists {
			return nil, sourceError(ports.LiveSourceUnsafe, fmt.Errorf("duplicate object path"))
		}
		entries[value] = oid
	}
	if _, err := liveSortedPaths(entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (reader *liveSourceReader) Read(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if ctx == nil {
		return ports.LiveSourceFile{}, sourceError(ports.LiveSourceInvalid, fmt.Errorf("nil source context"))
	}
	if err := ctx.Err(); err != nil {
		return ports.LiveSourceFile{}, err
	}
	if reader.closed {
		return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnavailable, fmt.Errorf("source reader is closed"))
	}
	if err := reader.revalidate(ctx); err != nil {
		return ports.LiveSourceFile{}, err
	}
	if !path.Valid() || reader.excluded(path.String()) {
		return ports.LiveSourceFile{}, citationSourceError(ports.LiveSourceUnsafe, fmt.Errorf("invalid source path"))
	}
	var data []byte
	var err error
	if side == domain.LiveSourceWorktree && reader.target.Selector().Scope() == domain.LiveSourceWorkspace {
		// Ignore rules select candidates; they do not forbid relevant support.
		data, err = reader.readRegular(path)
		pathStr := path.String()
		foldedPath := liveFoldPath(pathStr)
		ancestors := workspaceProperAncestors(pathStr)
		if err == nil {
			if _, exactDir := reader.admittedWorkspaceDirs[pathStr]; exactDir {
				return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnsafe, fmt.Errorf("admitted directory replaced by regular file"))
			}
			if driftErr := reader.verifyAdmittedDirectories(reader.admittedWorkspaceDirsFolded[foldedPath]); driftErr != nil {
				return ports.LiveSourceFile{}, driftErr
			}
			for _, anc := range ancestors {
				if _, exactFile := reader.admittedWorkspace[anc]; exactFile {
					return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnsafe, fmt.Errorf("admitted regular file replaced by directory"))
				}
				if driftErr := reader.verifyAdmittedRegularFiles(reader.admittedWorkspaceFolded[liveFoldPath(anc)]); driftErr != nil {
					return ports.LiveSourceFile{}, driftErr
				}
			}
		} else {
			var initialErr initialOpenError
			_, admittedExact := reader.admittedWorkspace[pathStr]
			isInitial := errors.As(err, &initialErr)
			unsafeKind := errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, errLiveDirectory) || errors.Is(err, errLiveNotRegular)
			if isInitial && !admittedExact {
				var driftErr error
				driftErr = combineWorkspaceDriftError(driftErr, reader.verifyAdmittedRegularFiles(reader.admittedWorkspaceFolded[foldedPath]))
				if _, exactDir := reader.admittedWorkspaceDirs[pathStr]; exactDir && !errors.Is(err, errLiveDirectory) {
					if unsafeKind {
						driftErr = combineWorkspaceDriftError(driftErr, sourceError(ports.LiveSourceUnsafe, err))
					} else {
						driftErr = combineWorkspaceDriftError(driftErr, sourceError(ports.LiveSourceUnavailable, err))
					}
				}
				driftErr = combineWorkspaceDriftError(driftErr, reader.verifyAdmittedDirectories(reader.admittedWorkspaceDirsFolded[foldedPath]))
				for _, anc := range ancestors {
					foldedAnc := liveFoldPath(anc)
					driftErr = combineWorkspaceDriftError(driftErr, reader.verifyAdmittedDirectories(reader.admittedWorkspaceDirsFolded[foldedAnc]))
					driftErr = combineWorkspaceDriftError(driftErr, reader.verifyAdmittedRegularFiles(reader.admittedWorkspaceFolded[foldedAnc]))
				}
				if driftErr != nil {
					return ports.LiveSourceFile{}, driftErr
				}
				if revalErr := reader.revalidate(ctx); revalErr != nil {
					return ports.LiveSourceFile{}, revalErr
				}
				if unsafeKind {
					return ports.LiveSourceFile{}, citationSourceError(ports.LiveSourceUnsafe, err)
				}
				if errors.Is(err, unix.ENOENT) {
					return ports.LiveSourceFile{}, citationSourceError(ports.LiveSourceUnavailable, err)
				}
			}
			if unsafeKind {
				return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnsafe, err)
			}
		}
	} else {
		entries, entriesErr := reader.entries(ctx, side, &path)
		if entriesErr != nil {
			return ports.LiveSourceFile{}, entriesErr
		}
		oid, found := entries[path.String()]
		if !found {
			if side == domain.LiveSourceIndex {
				if _, admitted := reader.admittedIndex[path.String()]; admitted {
					return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnavailable, fmt.Errorf("path is absent from source side"))
				}
			}
			return ports.LiveSourceFile{}, citationSourceError(ports.LiveSourceUnavailable, fmt.Errorf("path is absent from source side"))
		}
		result, readErr := reader.run(ctx, "cat-file", "blob", oid.String())
		data, err = result.Stdout, readErr
	}
	if err != nil {
		return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnavailable, err)
	}
	if err := reader.revalidate(ctx); err != nil {
		return ports.LiveSourceFile{}, err
	}
	mediaType := rasterMediaType(path.String())
	if mediaType == "" {
		mediaType = "text/plain"
		if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
			mediaType = "application/octet-stream"
		}
	}
	file, err := ports.NewLiveSourceFile(path, data, mediaType)
	if err != nil {
		return ports.LiveSourceFile{}, sourceError(ports.LiveSourceUnsupported, err)
	}
	return file, nil
}

// AdmitPath authorizes a path without reading its body. The worktree branch
// keeps Read's namespace identity check: open the path through the
// descriptor walk, stat it, reopen through the same walk, stat again, and
// require the same device and inode. Reopen errors of the unsafe kinds
// (ELOOP, ENOTDIR, directory, non-regular) map to unsafe_source; a
// device/inode mismatch, or any other error including ENOENT, maps to
// source_unavailable. For static input states the typed outcomes match
// Read's path-shaped outcomes; only Read's content validation and body
// stability checks are absent here.
func (reader *liveSourceReader) AdmitPath(ctx context.Context, side domain.LiveSourceSide, path ports.SafeRelativePath) error {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if !path.Valid() || reader.excluded(path.String()) {
		return sourceError(ports.LiveSourceUnsafe, fmt.Errorf("invalid source path"))
	}
	if err := reader.revalidate(ctx); err != nil {
		return err
	}
	if side == domain.LiveSourceWorktree && reader.target.Selector().Scope() == domain.LiveSourceWorkspace {
		admitOpenError := func(err error) error {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, errLiveDirectory) || errors.Is(err, errLiveNotRegular) {
				return sourceError(ports.LiveSourceUnsafe, err)
			}
			return sourceError(ports.LiveSourceUnavailable, err)
		}
		admitted, err := reader.openRegular(path)
		if err != nil {
			return admitOpenError(err)
		}
		var before unix.Stat_t
		if err := unix.Fstat(admitted, &before); err != nil {
			_ = unix.Close(admitted)
			return sourceError(ports.LiveSourceUnavailable, err)
		}
		reopened, err := reader.openRegular(path)
		if err != nil {
			_ = unix.Close(admitted)
			return admitOpenError(err)
		}
		var after unix.Stat_t
		statErr := unix.Fstat(reopened, &after)
		_ = unix.Close(reopened)
		_ = unix.Close(admitted)
		if statErr != nil {
			return sourceError(ports.LiveSourceUnavailable, statErr)
		}
		if !sameNamespaceFile(before, after) {
			return sourceError(ports.LiveSourceUnavailable, fmt.Errorf("source path namespace changed during admission"))
		}
	} else {
		entries, err := reader.entries(ctx, side, &path)
		if err != nil {
			return err
		}
		if _, found := entries[path.String()]; !found {
			return sourceError(ports.LiveSourceUnavailable, fmt.Errorf("path is absent from source side"))
		}
	}
	return reader.revalidate(ctx)
}

type rootOpenError struct{ err error }

func (failure rootOpenError) Error() string { return failure.err.Error() }
func (failure rootOpenError) Unwrap() error { return failure.err }

func (reader *liveSourceReader) openRegular(path ports.SafeRelativePath) (int, error) {
	fd, err := reader.openRegularObserved(path)
	var rootErr rootOpenError
	if errors.As(err, &rootErr) {
		return -1, rootErr.err
	}
	return fd, err
}

func (reader *liveSourceReader) openRegularObserved(path ports.SafeRelativePath) (int, error) {
	return reader.openRegularWithParent(path, nil)
}

func (reader *liveSourceReader) openRegularWithParent(path ports.SafeRelativePath, parent *unix.Stat_t) (int, error) {
	fd, err := reader.openPathWithParent(path.String(), false, parent)
	if err != nil {
		return -1, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			return -1, errLiveDirectory
		}
		return -1, errLiveNotRegular
	}
	return fd, nil
}

func (reader *liveSourceReader) openPath(relative string, directory bool) (int, error) {
	fd, err := reader.openPathObserved(relative, directory)
	var rootErr rootOpenError
	if errors.As(err, &rootErr) {
		return -1, rootErr.err
	}
	return fd, err
}

func (reader *liveSourceReader) openPathObserved(relative string, directory bool) (int, error) {
	return reader.openPathWithParent(relative, directory, nil)
}

func (reader *liveSourceReader) openPathWithParent(relative string, directory bool, parent *unix.Stat_t) (int, error) {
	fd, err := unix.Openat(int(reader.rootDir.file.Fd()), ".", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, rootOpenError{err: err}
	}
	if relative == "" {
		return fd, nil
	}
	parts := strings.Split(relative, "/")
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		if i < len(parts)-1 || directory {
			flags |= unix.O_DIRECTORY
		}
		if i == len(parts)-1 && parent != nil {
			if err := unix.Fstat(fd, parent); err != nil {
				_ = unix.Close(fd)
				return -1, err
			}
		}
		next, openErr := unix.Openat(fd, part, flags, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}

type initialOpenError struct {
	err error
}

func (failure initialOpenError) Error() string { return failure.err.Error() }
func (failure initialOpenError) Unwrap() error { return failure.err }

func (reader *liveSourceReader) readRegular(path ports.SafeRelativePath) ([]byte, error) {
	return reader.readRegularObserved(path, 0)
}

// sameNamespaceFile reports whether two stat observations name the same file
// object. Admission checks namespace identity only; body reads additionally
// require size and timestamps through sameStableFile.
func sameNamespaceFile(left, right unix.Stat_t) bool {
	return left.Dev == right.Dev && left.Ino == right.Ino
}

func (reader *liveSourceReader) readRegularWithLimit(path ports.SafeRelativePath, limit int64) ([]byte, error) {
	data, err := reader.readRegularObserved(path, limit)
	var initial initialOpenError
	if errors.As(err, &initial) {
		return nil, initial.err
	}
	return data, err
}

func (reader *liveSourceReader) readRegularObserved(path ports.SafeRelativePath, limit int64) ([]byte, error) {
	var originalParent, reopenedParent unix.Stat_t
	fd, err := reader.openRegularWithParent(path, &originalParent)
	if err != nil {
		var rootErr rootOpenError
		if errors.As(err, &rootErr) {
			return nil, rootErr.err
		}
		return nil, initialOpenError{err: err}
	}
	file := os.NewFile(uintptr(fd), path.String())
	defer file.Close()
	var before, after unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, err
	}
	var input io.Reader = file
	if limit > 0 {
		input = io.LimitReader(file, limit+1)
	}
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, fmt.Errorf("source configuration exceeds its byte limit")
	}
	if err := unix.Fstat(fd, &after); err != nil || !sameStableFile(before, after) {
		return nil, fmt.Errorf("source file changed during read")
	}
	if reader.beforeReadReopen != nil {
		reader.beforeReadReopen()
	}
	reopened, err := reader.openRegularWithParent(path, &reopenedParent)
	if err != nil {
		return nil, err
	}
	statErr := unix.Fstat(reopened, &after)
	_ = unix.Close(reopened)
	if statErr != nil || !sameStableFile(before, after) || !sameNamespaceFile(originalParent, reopenedParent) {
		return nil, fmt.Errorf("source file namespace changed during read")
	}
	return data, nil
}

func (reader *liveSourceReader) Close() error {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if reader.closed {
		return nil
	}
	reader.closed = true
	reader.inventories = nil
	reader.admittedWorkspace = nil
	reader.admittedWorkspaceFolded = nil
	reader.admittedWorkspaceDirs = nil
	reader.admittedWorkspaceDirsFolded = nil
	reader.admittedIndex = nil
	reader.configDigests = nil
	var err error
	if reader.lease != nil {
		err = reader.lease.Close()
	}
	return errors.Join(err, reader.source.close())
}

func liveFoldPath(path string) string {
	return cases.Fold().String(norm.NFC.String(path))
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func workspaceProperAncestors(pathStr string) []string {
	var ancestors []string
	for idx := 0; idx < len(pathStr); idx++ {
		if pathStr[idx] == '/' {
			ancestors = append(ancestors, pathStr[:idx])
		}
	}
	return ancestors
}

func combineWorkspaceDriftError(current, next error) error {
	if next == nil {
		return current
	}
	if current == nil {
		return next
	}
	var curTyped, nextTyped *ports.LiveSourceError
	if errors.As(next, &nextTyped) && nextTyped.Code() == ports.LiveSourceUnsafe {
		if !errors.As(current, &curTyped) || curTyped.Code() != ports.LiveSourceUnsafe {
			return next
		}
	}
	return current
}

func (reader *liveSourceReader) verifyAdmittedRegularFiles(paths []string) error {
	var worst error
	for _, orig := range paths {
		origPath, err := ports.NewSafeRelativePath(orig)
		if err != nil {
			worst = combineWorkspaceDriftError(worst, sourceError(ports.LiveSourceUnsafe, err))
			continue
		}
		fd, err := reader.openRegular(origPath)
		if err == nil {
			_ = unix.Close(fd)
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			worst = combineWorkspaceDriftError(worst, sourceError(ports.LiveSourceUnavailable, err))
		} else {
			worst = combineWorkspaceDriftError(worst, sourceError(ports.LiveSourceUnsafe, err))
		}
	}
	return worst
}

func (reader *liveSourceReader) verifyAdmittedDirectories(paths []string) error {
	var worst error
	for _, orig := range paths {
		fd, err := reader.openPath(orig, true)
		if err == nil {
			_ = unix.Close(fd)
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			worst = combineWorkspaceDriftError(worst, sourceError(ports.LiveSourceUnavailable, err))
		} else {
			worst = combineWorkspaceDriftError(worst, sourceError(ports.LiveSourceUnsafe, err))
		}
	}
	return worst
}

func sourceError(code ports.LiveSourceErrorCode, cause error) error {
	var typed *ports.LiveSourceError
	if errors.As(cause, &typed) || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}
	return ports.NewLiveSourceError(code, cause)
}

func citationSourceError(code ports.LiveSourceErrorCode, cause error) error {
	var typed *ports.LiveSourceError
	if errors.As(cause, &typed) || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}
	return ports.NewLiveSourceCitationError(code, cause)
}

func liveExcluded(path string) bool {
	for _, part := range strings.Split(path, "/") {
		switch strings.ToLower(part) {
		case ".git", ".mulgae", ".codex", ".grok", ".zcode":
			return true
		}
	}
	return false
}

func (reader *liveSourceReader) excluded(path string) bool {
	return liveExcluded(path) || reader.protectedPath(filepath.Join(reader.root.String(), filepath.FromSlash(path)))
}

// Protected roots are canonical machine-owned credential/runtime locations
// supplied by application admission, including named Codex profile homes.
func (reader *liveSourceReader) protectedPath(path string) bool {
	fold := cases.Fold()
	full := fold.String(norm.NFC.String(path))
	for _, root := range reader.protectedRoots {
		relative, err := filepath.Rel(fold.String(norm.NFC.String(root.String())), full)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, "../") {
			return true
		}
	}
	return false
}

func livePath(value string) (ports.SafeRelativePath, error) {
	path, err := ports.NewSafeRelativePath(value)
	if err != nil || !utf8.ValidString(value) || norm.NFC.String(value) != value {
		return ports.SafeRelativePath{}, sourceError(ports.LiveSourceUnsafe, fmt.Errorf("non-canonical source path"))
	}
	return path, nil
}

func liveNULFields(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != 0 {
		return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("inventory is not NUL-terminated"))
	}
	fields := strings.Split(string(data[:len(data)-1]), "\x00")
	return fields, nil
}

func liveSortedPaths(entries map[string]ports.GitObjectID) ([]ports.SafeRelativePath, error) {
	values := make([]string, 0, len(entries))
	for value := range entries {
		values = append(values, value)
	}
	sort.Strings(values)
	seen := make(map[string]bool)
	fold := cases.Fold()
	paths := make([]ports.SafeRelativePath, 0, len(values))
	for _, value := range values {
		path, err := livePath(value)
		if err != nil {
			return nil, err
		}
		key := fold.String(value)
		if seen[key] {
			return nil, sourceError(ports.LiveSourceUnsafe, fmt.Errorf("source path collision"))
		}
		seen[key] = true
		paths = append(paths, path)
	}
	return paths, nil
}

// OpenUnboundWorkspaceRoot pins only a non-Git root, without selecting or reading
// source files. It cannot turn failed Git binding into a new startup anchor.
func OpenUnboundWorkspaceRoot(ctx context.Context, root ports.AnchoredRoot) (ports.WorkspaceRootLease, error) {
	if ctx == nil || !root.Valid() {
		return nil, sourceError(ports.LiveSourceInvalid, fmt.Errorf("invalid workspace root"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	source, directory, err := openCanonicalRepositoryRoot(root.String())
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnsafe, err)
	}
	reader := &liveSourceReader{root: root, source: source, rootDir: directory, readExecutionConfig: readCanonicalGitMetadata}
	var observed unix.Stat_t
	err = unix.Fstat(int(directory.file.Fd()), &observed)
	if err == nil {
		reader.root, err = bindingDescriptorRoot(directory.file, observed)
	}
	lease := &unboundWorkspaceRootLease{reader: reader}
	if err == nil {
		err = lease.Revalidate(ctx)
	}
	if err != nil {
		return nil, sourceError(ports.LiveSourceUnsafe, errors.Join(err, reader.Close()))
	}
	return lease, nil
}

type unboundWorkspaceRootLease struct{ reader *liveSourceReader }

func (lease *unboundWorkspaceRootLease) Revalidate(ctx context.Context) error {
	reader := lease.reader
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if err := reader.revalidate(ctx); err != nil {
		return err
	}
	var entry unix.Stat_t
	if err := unix.Fstatat(int(reader.rootDir.file.Fd()), ".git", &entry, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
		if err == nil {
			err = fmt.Errorf("non-Git startup root acquired Git metadata")
		}
		return sourceError(ports.LiveSourceUnsafe, err)
	}
	return ctx.Err()
}

func (lease *unboundWorkspaceRootLease) Close() error { return lease.reader.Close() }
