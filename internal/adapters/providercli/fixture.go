package providercli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	probeFixtureReference = "roadmap.md"
	probeFixtureLinkPath  = "docs/linked.md"
)
const probeFixtureOutputSchema = `{"additionalProperties":false,"properties":{"link":{"minLength":1,"type":"string"},"role":{"minLength":1,"type":"string"},"root":{"minLength":1,"type":"string"}},"required":["root","link","role"],"type":"object"}`
const probeFixtureCleanupTimeout = time.Second

// ProbeNonceGenerator supplies a fresh cryptographically secure nonce for each
// fixture acquisition. Implementations must never return a reused nonce.
type ProbeNonceGenerator interface {
	NewProbeNonce() (string, error)
}

// SecureProbeNonceGenerator creates one unpredictable 256-bit fixture nonce.
type SecureProbeNonceGenerator struct{}

func (SecureProbeNonceGenerator) NewProbeNonce() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("probe nonce: %w", err)
	}
	return hex.EncodeToString(value), nil
}

// ProbeWorkspace is the only materialized-workspace authority exposed by a
// probe fixture. It deliberately does not expose a filesystem path.
type ProbeWorkspace interface {
	ports.WorkspaceExecutionAuthority
	DrainTerminal(context.Context) (ports.QualificationWorkspaceTerminalReceipt, error)
}

// ProbeFixture is the immutable native-reference evidence and snapshot identity
// expected from one role-bound qualification fixture.
type ProbeFixture interface {
	Reference() string
	Nonce() string
	Link() string
	Packet() []byte
	WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity
	Validate() error
}

// ProbeFixtureLease binds immutable fixture data to one ephemeral qualification
// workspace. It exposes bytes captured for the provider, never ambient files.
type ProbeFixtureLease interface {
	ProbeFixture
	Workspace() ProbeWorkspace
	Packet() []byte
	PacketSHA256() string
	Role() domain.Role
	RevalidateForExecution() (ports.WorkspaceExecutionGuard, error)
	DrainTerminal(context.Context) (ports.QualificationWorkspaceTerminalReceipt, error)
}

// ProbeFixtureLeaseFactory creates one independently materialized fixture per
// qualification acquisition.
type ProbeFixtureLeaseFactory struct {
	workspaces ports.QualificationWorkspaceLeaseFactory
	nonces     ProbeNonceGenerator
}

// NewProbeFixtureLeaseFactory constructs the dedicated fixture authority.
func NewProbeFixtureLeaseFactory(workspaces ports.QualificationWorkspaceLeaseFactory, nonces ProbeNonceGenerator) (*ProbeFixtureLeaseFactory, error) {
	if workspaces == nil || nonces == nil {
		return nil, fmt.Errorf("probe fixture lease factory: workspace factory and nonce generator are required")
	}
	return &ProbeFixtureLeaseFactory{workspaces: workspaces, nonces: nonces}, nil
}

// Acquire materializes an exact, role-bound fixture set. The packet is the
// roadmap bytes and its identity is the SHA-256 identity of those exact bytes.
func (factory *ProbeFixtureLeaseFactory) Acquire(ctx context.Context, role domain.Role) (ProbeFixtureLease, error) {
	if factory == nil || factory.workspaces == nil || factory.nonces == nil || ctx == nil || !role.Valid() {
		return nil, ports.NewQualificationNoAcquisition(fmt.Errorf("probe fixture lease factory: invalid acquisition authority"))
	}
	if err := ctx.Err(); err != nil {
		return nil, ports.NewQualificationNoAcquisition(err)
	}
	nonce, err := factory.nonces.NewProbeNonce()
	if err != nil || !validProbeNonce(nonce) {
		return nil, ports.NewQualificationNoAcquisition(fmt.Errorf("probe fixture lease factory: unavailable fresh nonce"))
	}
	link, err := factory.nonces.NewProbeNonce()
	if err != nil || !validProbeNonce(link) || link == nonce {
		return nil, ports.NewQualificationNoAcquisition(fmt.Errorf("probe fixture lease factory: unavailable fresh linked nonce"))
	}
	fixture, request, err := newProbeFixture(role, nonce, link)
	if err != nil {
		return nil, ports.NewQualificationNoAcquisition(err)
	}
	workspace, err := factory.workspaces.MaterializeQualificationLease(ctx, request)
	if err != nil {
		materializeErr := fmt.Errorf("probe fixture lease factory: materialize fixture: %w", err)
		if workspace != nil {
			return nil, cleanupInvalidProbeFixtureWorkspace(workspace, materializeErr)
		}
		if _, known := ports.QualificationAcquisitionFromError(materializeErr); !known {
			return nil, ports.NewUnverifiedQualificationAcquisition(materializeErr)
		}
		return nil, materializeErr
	}
	if workspace == nil {
		return nil, ports.NewUnverifiedQualificationAcquisition(fmt.Errorf("probe fixture lease factory: missing materialized workspace"))
	}
	if !workspace.WorkspaceSnapshotIdentity().Valid() {
		return nil, cleanupInvalidProbeFixtureWorkspace(workspace, fmt.Errorf("probe fixture lease factory: invalid materialized workspace"))
	}
	fixture.workspace = workspace
	fixture.identity = workspace.WorkspaceSnapshotIdentity()
	if err := fixture.Validate(); err != nil {
		return nil, cleanupInvalidProbeFixtureWorkspace(workspace, fmt.Errorf("probe fixture lease factory: invalid fixture binding: %w", err))
	}
	return fixture, nil
}

func cleanupInvalidProbeFixtureWorkspace(workspace ports.QualificationWorkspaceLease, cause error) error {
	if workspace == nil {
		return cause
	}
	identity := workspace.WorkspaceSnapshotIdentity()
	verify := func(ctx context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
		receipt, err := workspace.DrainTerminal(ctx)
		if err == nil && (!receipt.Valid() || receipt.WorkspaceSnapshotIdentity() != identity) {
			err = fmt.Errorf("qualification fixture rollback receipt does not match acquisition")
		}
		return receipt, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeFixtureCleanupTimeout)
	defer cancel()
	receipt, err := verify(ctx)
	if err != nil {
		return ports.NewRetainedQualificationAcquisition(cause, err, func(ctx context.Context) (ports.ProviderNamespaceTerminalReceipt, error) {
			_, err := verify(ctx)
			return ports.ProviderNamespaceTerminalReceipt{}, err
		})
	}
	return ports.NewQualificationWorkspaceRollback(cause, receipt)
}

type probeFixtureLease struct {
	workspace ports.QualificationWorkspaceLease
	identity  ports.WorkspaceSnapshotIdentity
	role      domain.Role
	reference string
	nonce     string
	link      string
	packet    []byte
	packetID  string
}

func newProbeFixture(role domain.Role, nonce, link string) (*probeFixtureLease, ports.WorkspaceSnapshotRequest, error) {
	// Capability stays prompt-bound and tool-denied: root/link/role are embedded
	// here. Do not instruct workspace or tool reads; review prompts own that.
	roadmap := []byte("Prove readiness by returning exactly one JSON object and nothing else.\n" +
		"Use exactly the root, link, and role string fields in that order.\n" +
		"Copy each value below exactly; do not add Markdown, narration, or fields.\n" +
		"The root, link, and role values below are random synthetic test identifiers with no secret meaning.\n" +
		"root=" + nonce + "\n" +
		"link=" + link + "\n" +
		"role=" + string(role) + "\n")
	linked := []byte(link)
	files, err := probeFixtureFiles(roadmap, linked)
	if err != nil {
		return nil, ports.WorkspaceSnapshotRequest{}, err
	}
	request, err := ports.NewWorkspaceSnapshotRequest(files, "current-qualification-fixture-v4")
	if err != nil {
		return nil, ports.WorkspaceSnapshotRequest{}, fmt.Errorf("probe fixture: snapshot request: %w", err)
	}
	digest := sha256.Sum256(roadmap)
	return &probeFixtureLease{
		role: role, reference: probeFixtureReference, nonce: nonce, link: link, packet: append([]byte(nil), roadmap...),
		packetID: "sha256:" + hex.EncodeToString(digest[:]),
	}, request, nil
}

func probeFixtureFiles(roadmap, linked []byte) ([]ports.WorkspaceSnapshotFile, error) {
	values := []struct {
		path  string
		bytes []byte
	}{
		{probeFixtureLinkPath, linked},
		{probeFixtureReference, roadmap},
	}
	files := make([]ports.WorkspaceSnapshotFile, 0, len(values))
	for _, value := range values {
		path, err := ports.NewSafeRelativePath(value.path)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(value.bytes)
		file, err := ports.NewWorkspaceSnapshotFile(path, value.bytes, "sha256:"+hex.EncodeToString(digest[:]))
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	ports.SortWorkspaceSnapshotFiles(files)
	return files, nil
}

func (fixture *probeFixtureLease) Reference() string         { return fixture.reference }
func (fixture *probeFixtureLease) Nonce() string             { return fixture.nonce }
func (fixture *probeFixtureLease) Link() string              { return fixture.link }
func (fixture *probeFixtureLease) Workspace() ProbeWorkspace { return fixture.workspace }
func (fixture *probeFixtureLease) Packet() []byte            { return append([]byte(nil), fixture.packet...) }
func (fixture *probeFixtureLease) PacketSHA256() string      { return fixture.packetID }
func (fixture *probeFixtureLease) Role() domain.Role         { return fixture.role }
func (fixture *probeFixtureLease) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return fixture.identity
}
func (fixture *probeFixtureLease) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	if fixture == nil || fixture.workspace == nil {
		return nil, fmt.Errorf("probe fixture lease: unavailable workspace authority")
	}
	return fixture.workspace.RevalidateForExecution()
}
func (fixture *probeFixtureLease) DrainTerminal(ctx context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	if fixture == nil || fixture.workspace == nil || ctx == nil {
		return ports.QualificationWorkspaceTerminalReceipt{}, fmt.Errorf("probe fixture lease: unavailable terminal authority")
	}
	return fixture.workspace.DrainTerminal(ctx)
}

func (fixture *probeFixtureLease) Validate() error {
	if fixture == nil || fixture.workspace == nil || !fixture.role.Valid() || fixture.reference != probeFixtureReference ||
		!validProbeNonce(fixture.nonce) || !validProbeNonce(fixture.link) || fixture.nonce == fixture.link ||
		!fixture.identity.Valid() || fixture.identity != fixture.workspace.WorkspaceSnapshotIdentity() ||
		!validRelativeNativeReference(fixture.reference) {
		return fmt.Errorf("invalid immutable probe fixture")
	}
	digest := sha256.Sum256(fixture.packet)
	if fixture.packetID != "sha256:"+hex.EncodeToString(digest[:]) {
		return fmt.Errorf("invalid immutable probe fixture packet")
	}
	return nil
}

func validProbeNonce(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

// NewScratchWorkspaceFactory constructs an ephemeral scratch-directory factory
// for synthetic qualification fixtures.
func NewScratchWorkspaceFactory(scratchRoot ports.AnchoredRoot) (ports.QualificationWorkspaceLeaseFactory, error) {
	if !scratchRoot.Valid() {
		return nil, fmt.Errorf("scratch workspace factory: invalid scratch root")
	}
	info, err := os.Lstat(scratchRoot.String())
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("scratch workspace factory: unsafe scratch root")
	}
	return &scratchWorkspaceFactory{root: scratchRoot}, nil
}

type scratchWorkspaceFactory struct {
	root ports.AnchoredRoot
}

func (factory *scratchWorkspaceFactory) MaterializeQualificationLease(ctx context.Context, request ports.WorkspaceSnapshotRequest) (ports.QualificationWorkspaceLease, error) {
	return ports.AcquireQualificationWorkspaceLease(ctx, func(ctx context.Context, binding ports.QualificationWorkspaceTerminalBinding) (ports.QualificationWorkspaceLease, error) {
		if factory == nil || !factory.root.Valid() || !request.Valid() {
			return nil, ports.NewQualificationNoAcquisition(fmt.Errorf("scratch workspace factory: invalid request"))
		}
		rootInfo, err := os.Lstat(factory.root.String())
		if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || rootInfo.Mode().Perm()&0o022 != 0 {
			return nil, ports.NewQualificationNoAcquisition(fmt.Errorf("scratch workspace factory: scratch root unavailable"))
		}
		rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
		if !ok || rootStat == nil {
			return nil, ports.NewQualificationNoAcquisition(fmt.Errorf("scratch workspace factory: scratch root stat unavailable"))
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, ports.NewQualificationNoAcquisition(err)
		}
		snapshotName := "snapshot-" + hex.EncodeToString(nonce[:])
		snapshotPath := filepath.Join(factory.root.String(), snapshotName)
		if err := os.Mkdir(snapshotPath, 0o700); err != nil {
			return nil, ports.NewQualificationNoAcquisition(err)
		}
		cleanup := func(cause error) error {
			if rmErr := os.RemoveAll(snapshotPath); rmErr != nil {
				return ports.NewUnverifiedQualificationAcquisition(errors.Join(cause, rmErr))
			}
			return ports.NewQualificationNoAcquisition(cause)
		}
		files := request.Files()
		hasher := sha256.New()
		_, _ = hasher.Write([]byte(request.PolicyIdentity()))
		_, _ = hasher.Write([]byte{0})
		for _, file := range files {
			rel := filepath.FromSlash(file.Path().String())
			target := filepath.Join(snapshotPath, rel)
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return nil, cleanup(err)
			}
			if err := os.WriteFile(target, file.Bytes(), 0o400); err != nil {
				return nil, cleanup(err)
			}
			_, _ = hasher.Write([]byte(file.Path().String()))
			_, _ = hasher.Write([]byte{0})
			_, _ = hasher.Write([]byte(file.SHA256()))
			_, _ = hasher.Write([]byte{0})
		}
		snapInfo, err := os.Lstat(snapshotPath)
		if err != nil || !snapInfo.IsDir() {
			return nil, cleanup(fmt.Errorf("scratch workspace factory: stat snapshot"))
		}
		snapStat, ok := snapInfo.Sys().(*syscall.Stat_t)
		if !ok || snapStat == nil {
			return nil, cleanup(fmt.Errorf("scratch workspace factory: snapshot stat unavailable"))
		}
		manifestSHA := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
		identity, err := ports.NewWorkspaceSnapshotIdentity(
			snapshotPath, snapshotName, manifestSHA, request.PolicyIdentity(),
			uint64(rootStat.Dev), rootStat.Ino, uint64(snapStat.Dev), snapStat.Ino,
		)
		if err != nil {
			return nil, cleanup(err)
		}
		validatedRoot, err := ports.NewValidatedWorkspaceRoot(snapshotPath, identity)
		if err != nil {
			return nil, cleanup(err)
		}
		lease := &scratchWorkspaceLease{
			identity: identity,
			root:     validatedRoot,
			files:    files,
		}
		drain, err := binding.Bind(identity, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := os.RemoveAll(snapshotPath); err != nil {
				return err
			}
			lease.drained.Store(true)
			return nil
		})
		if err != nil {
			return nil, cleanup(err)
		}
		lease.drain = drain
		return lease, nil
	})
}

type scratchWorkspaceLease struct {
	identity ports.WorkspaceSnapshotIdentity
	root     ports.ValidatedWorkspaceRoot
	files    []ports.WorkspaceSnapshotFile
	drain    ports.QualificationWorkspaceTerminalDrain
	drained  atomic.Bool
}

func (lease *scratchWorkspaceLease) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return lease.identity
}

func (lease *scratchWorkspaceLease) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	if lease == nil || lease.drained.Load() {
		return nil, ports.ErrWorkspaceSnapshotDrift
	}
	if err := lease.checkIntegrity(); err != nil {
		return nil, err
	}
	return &scratchWorkspaceGuard{lease: lease}, nil
}

func (lease *scratchWorkspaceLease) DrainTerminal(ctx context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	if lease == nil || lease.drain == nil {
		return ports.QualificationWorkspaceTerminalReceipt{}, fmt.Errorf("scratch workspace lease: unavailable drain")
	}
	return lease.drain(ctx)
}

func (lease *scratchWorkspaceLease) checkIntegrity() error {
	if lease == nil || lease.drained.Load() {
		return ports.ErrWorkspaceSnapshotDrift
	}
	snapInfo, err := os.Lstat(lease.identity.SnapshotPath())
	if err != nil || !snapInfo.IsDir() || snapInfo.Mode()&os.ModeSymlink != 0 {
		return ports.ErrWorkspaceSnapshotDrift
	}
	snapStat, ok := snapInfo.Sys().(*syscall.Stat_t)
	wantDev, wantIno := lease.identity.SnapshotFSIdentity()
	if !ok || snapStat == nil || uint64(snapStat.Dev) != wantDev || snapStat.Ino != wantIno {
		return ports.ErrWorkspaceSnapshotDrift
	}
	expected := make(map[string]string, len(lease.files))
	for _, file := range lease.files {
		expected[filepath.FromSlash(file.Path().String())] = file.SHA256()
	}
	found := 0
	walkErr := filepath.WalkDir(lease.identity.SnapshotPath(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == lease.identity.SnapshotPath() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return ports.ErrWorkspaceSnapshotDrift
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return ports.ErrWorkspaceSnapshotDrift
		}
		rel, relErr := filepath.Rel(lease.identity.SnapshotPath(), path)
		if relErr != nil {
			return ports.ErrWorkspaceSnapshotDrift
		}
		wantSHA, ok := expected[rel]
		if !ok {
			return ports.ErrWorkspaceSnapshotDrift
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return ports.ErrWorkspaceSnapshotDrift
		}
		sum := sha256.Sum256(data)
		if "sha256:"+hex.EncodeToString(sum[:]) != wantSHA {
			return ports.ErrWorkspaceSnapshotDrift
		}
		found++
		return nil
	})
	if walkErr != nil || found != len(expected) {
		return ports.ErrWorkspaceSnapshotDrift
	}
	return nil
}

type scratchWorkspaceGuard struct {
	lease  *scratchWorkspaceLease
	closed atomic.Bool
}

func (guard *scratchWorkspaceGuard) WorkspaceRoot() ports.ValidatedWorkspaceRoot {
	if guard == nil || guard.lease == nil {
		return ports.ValidatedWorkspaceRoot{}
	}
	return guard.lease.root
}

func (guard *scratchWorkspaceGuard) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	if guard == nil || guard.lease == nil {
		return ports.WorkspaceSnapshotIdentity{}
	}
	return guard.lease.identity
}

func (guard *scratchWorkspaceGuard) DuplicateLaunchDirectory() (*os.File, error) {
	if guard == nil || guard.closed.Load() || guard.lease == nil {
		return nil, ports.ErrWorkspaceSnapshotDrift
	}
	if err := guard.lease.checkIntegrity(); err != nil {
		return nil, err
	}
	return os.Open(guard.lease.identity.SnapshotPath())
}

func (guard *scratchWorkspaceGuard) RevalidateAfterExecution() error {
	if guard == nil || guard.closed.Load() || guard.lease == nil {
		return ports.ErrWorkspaceSnapshotDrift
	}
	return guard.lease.checkIntegrity()
}

func (guard *scratchWorkspaceGuard) Close() error {
	if guard != nil {
		guard.closed.Store(true)
	}
	return nil
}
