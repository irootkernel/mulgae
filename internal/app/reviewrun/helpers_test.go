package reviewrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/irootkernel/mulgae/internal/adapters/providercli"
	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type authorityCandidateSource struct {
	candidates []QualifiedRunCandidate
	err        error
}

func authorityLiveExecution(t *testing.T) ports.LiveReviewExecution {
	t.Helper()
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	path, _ := ports.NewSafeRelativePath("source.go")
	target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{{Kind: "included", After: path}})
	root, _ := ports.NewAnchoredRoot("/project")
	git, _ := ports.NewAnchoredRoot("/project/.git")
	home, _ := ports.NewAnchoredRoot("/neutral")
	credentials, _ := ports.NewAnchoredRoot("/credentials")
	reader := &promptLiveReader{target: target, binding: ports.ProjectBindingObservation{Root: root, GitDirectory: git, CommonDirectory: git, RootIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 2}, GitIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 3}, CommonIdentity: ports.ProjectDirectoryIdentity{Device: 1, Inode: 3}}}
	execution, err := ports.NewLiveReviewExecution(context.Background(), reader, promptLiveHome{root: home}, []ports.AnchoredRoot{credentials})
	if err != nil {
		t.Fatal(err)
	}
	return execution
}

func (source authorityCandidateSource) BindLiveQualifiedRunContext(ctx context.Context, _ ports.LiveReviewExecution) (context.Context, error) {
	return ctx, nil
}
func (source authorityCandidateSource) NewLiveQualifiedRunCandidates(context.Context, ports.LiveSourceTarget, RunSelection) ([]QualifiedRunCandidate, error) {
	return source.candidates, source.err
}

type cancellationObservationStore struct {
	ownerTestStore
	bounded bool
}

func (s *cancellationObservationStore) UpdateObservation(ctx context.Context, root ports.AnchoredRoot, session domain.SessionID, run domain.RunID, reply ports.ReviewLockReply, at time.Time) (ports.ReviewLockRecord, error) {
	deadline, ok := ctx.Deadline()
	s.bounded = s.bounded && ok && time.Until(deadline) > 0 && time.Until(deadline) <= coordinationCallBudget
	if err := ctx.Err(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	return s.ownerTestStore.UpdateObservation(ctx, root, session, run, reply, at)
}

type cancellationAcquireTransport struct {
	*ownerTestTransport
	cancel context.CancelFunc
}

func (t *cancellationAcquireTransport) Acquire(ctx context.Context, raw []byte, refs domain.ConstrainedContextRefs) (ports.ReviewLockReply, error) {
	reply, err := t.ownerTestTransport.Acquire(ctx, raw, refs)
	t.cancel()
	return reply, err
}

type coordinationChangingAdmission struct {
	plan  ExecutionPlan
	calls int
	drift bool
}

func (admission *coordinationChangingAdmission) AdmitLive(context.Context, LiveRequest, ports.LiveSourceReader, domain.ProjectBinding) (ExecutionPlan, error) {
	admission.calls++
	plan := admission.plan.clone()
	if admission.drift && admission.calls > 1 {
		plan.MaxWorkers++
	}
	return plan, nil
}

type ownerTestClock struct{}

func (ownerTestClock) Now() time.Time { return time.Now().UTC() }

type ownerTestStore struct {
	mu             sync.Mutex
	record         ports.ReviewLockRecord
	observationErr error
	localErr       error
	loadErr        error
}

func (store *ownerTestStore) LoadIntent(context.Context, ports.AnchoredRoot, domain.SessionID, domain.RunID) (ports.ReviewLockRecord, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.loadErr != nil {
		return ports.ReviewLockRecord{}, false, store.loadErr
	}
	return store.record, store.record.SchemaVersion != "", nil
}
func (store *ownerTestStore) PersistIntent(_ context.Context, _ ports.AnchoredRoot, record ports.ReviewLockRecord) (ports.ReviewLockRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.record = record
	return record, record.Validate()
}
func (store *ownerTestStore) UpdateObservation(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID, reply ports.ReviewLockReply, at time.Time) (ports.ReviewLockRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.observationErr != nil {
		return ports.ReviewLockRecord{}, store.observationErr
	}
	store.record.ObservedReceipt, store.record.ObservedRequest, store.record.UpdatedAt = &reply.Receipt, &reply.Current, at
	return store.record, store.record.Validate()
}
func (store *ownerTestStore) UpdateLocalDrain(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID, state ports.ReviewLocalDrainState, at time.Time) (ports.ReviewLockRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.localErr != nil {
		return ports.ReviewLockRecord{}, store.localErr
	}
	store.record.LocalDrainState, store.record.UpdatedAt = state, at
	return store.record, store.record.Validate()
}

type ownerTestTransport struct {
	mu                                                sync.Mutex
	installationID                                    string
	clock                                             ports.Clock
	current                                           ports.ReviewLockRequest
	queued                                            bool
	hold                                              time.Duration
	acquires, waits, releases, cancels, renews, lists int
	acquire                                           func(context.Context, []byte) (ports.ReviewLockReply, error)
	wait                                              func(context.Context, string) (ports.ReviewLockReply, error)
	releaseErr                                        error
	releaseCheck                                      func()
	renew                                             func(context.Context, string) (ports.ReviewLockReply, error)
	list                                              func(context.Context, string, string, int) (ports.ReviewLockList, error)
}

func (transport *ownerTestTransport) now() time.Time {
	if transport.clock != nil {
		return transport.clock.Now().UTC()
	}
	return time.Now().UTC()
}

func (transport *ownerTestTransport) instID() string {
	if transport.installationID != "" {
		return transport.installationID
	}
	return "test-installation"
}

func (transport *ownerTestTransport) Hello(context.Context) (ports.ReviewLockInstallation, error) {
	return ports.ReviewLockInstallation{Protocol: ports.HaepariProtocolID, ProtocolVersion: 1, InstallationID: transport.instID(), Capabilities: []string{ports.HaepariCapabilityManagedExecutionV1, ports.HaepariCapabilityAdvisoryLockV1}}, nil
}
func (transport *ownerTestTransport) InspectResource(context.Context, string) (ports.ReviewLockResource, error) {
	return ports.ReviewLockResource{InstallationID: transport.instID(), ResourceID: ports.HaepariReviewResourceID, Kind: "lock", Capacity: 1, ConfigurationDigest: strings.Repeat("a", 64), ConfigRevision: 1, Availability: "available"}, nil
}
func (transport *ownerTestTransport) reply(op ports.ReviewLockReceiptOperation) ports.ReviewLockReply {
	return ports.ReviewLockReply{Current: transport.current, Receipt: ports.ReviewLockReceipt{Operation: op, RequestID: transport.current.RequestID, GrantID: transport.current.GrantID, State: transport.current.State, RecordedAt: transport.now()}}
}
func (transport *ownerTestTransport) Acquire(ctx context.Context, raw []byte, _ domain.ConstrainedContextRefs) (ports.ReviewLockReply, error) {
	transport.mu.Lock()
	transport.acquires++
	custom := transport.acquire
	transport.mu.Unlock()
	if custom != nil {
		return custom(ctx, raw)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	var payload struct {
		LockID     string `json:"lock_id"`
		RequestKey string `json:"request_key"`
		Holder     string `json:"holder"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ports.ReviewLockReply{}, err
	}
	now := transport.now()
	transport.current = ports.ReviewLockRequest{InstallationID: transport.instID(), LockID: payload.LockID, RequestID: "request-1", RequestKey: payload.RequestKey, Holder: payload.Holder, State: ports.ReviewLockStateQueued, Sequence: 1, Slot: -1, QueuedAt: now}
	if !transport.queued {
		transport.grant()
	}
	return transport.reply(ports.ReviewLockReceiptOperationAcquire), nil
}
func (transport *ownerTestTransport) grant() {
	now := transport.now()
	if transport.current.RequestID == "" {
		transport.current.InstallationID = transport.instID()
		transport.current.LockID = ports.HaepariReviewResourceID
		transport.current.RequestID = "request-1"
		transport.current.RequestKey = "mulgae-review.parent-session.parent-run"
		transport.current.Holder = "mulgae-review/parent-session/parent-run"
		transport.current.Sequence = 1
		transport.current.QueuedAt = now
	}
	live := now.Add(time.Minute)
	hold := transport.hold
	if hold == 0 {
		hold = 24 * time.Hour
	}
	maximum := now.Add(hold)
	transport.current.State, transport.current.GrantID, transport.current.Generation, transport.current.Slot = ports.ReviewLockStateGranted, "grant-1", 1, 0
	transport.current.GrantedAt, transport.current.LivenessDeadline, transport.current.MaxHoldDeadline = &now, &live, &maximum
	transport.current.LivenessSeconds, transport.current.MaxHoldSeconds = 60, int64(hold/time.Second)
}
func (transport *ownerTestTransport) Wait(ctx context.Context, id string, _ time.Duration) (ports.ReviewLockReply, error) {
	transport.mu.Lock()
	transport.waits++
	wait := transport.wait
	transport.mu.Unlock()
	if wait != nil {
		return wait(ctx, id)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.grant()
	return transport.reply(ports.ReviewLockReceiptOperationClaim), nil
}
func (transport *ownerTestTransport) Renew(ctx context.Context, id string) (ports.ReviewLockReply, error) {
	if transport.renew != nil {
		return transport.renew(ctx, id)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.renews++
	if id != transport.current.GrantID {
		return ports.ReviewLockReply{}, errors.New("wrong grant")
	}
	live := transport.now().Add(time.Minute)
	transport.current.LivenessDeadline = &live
	return transport.reply(ports.ReviewLockReceiptOperationRenew), nil
}
func (transport *ownerTestTransport) Release(_ context.Context, id string) (ports.ReviewLockReply, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if transport.releaseCheck != nil {
		transport.releaseCheck()
	}
	transport.releases++
	if transport.releaseErr != nil {
		return ports.ReviewLockReply{}, transport.releaseErr
	}
	if id != transport.current.GrantID {
		return ports.ReviewLockReply{}, errors.New("wrong grant")
	}
	now := transport.now()
	operation := ports.ReviewLockReceiptOperationRelease
	transport.current.State = ports.ReviewLockStateReleased
	if transport.clock != nil && (!now.Before(*transport.current.LivenessDeadline) || !now.Before(*transport.current.MaxHoldDeadline)) {
		transport.current.State = ports.ReviewLockStateHoldExpired
		operation = ports.ReviewLockReceiptOperationExpire
	}
	transport.current.EndedAt = &now
	return transport.reply(operation), nil
}
func (transport *ownerTestTransport) Cancel(_ context.Context, id string) (ports.ReviewLockReply, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.cancels++
	if id != transport.current.RequestID {
		return ports.ReviewLockReply{}, errors.New("wrong request")
	}
	now := transport.now()
	transport.current.EndedAt = &now
	if transport.current.State == ports.ReviewLockStateGranted {
		transport.current.State = ports.ReviewLockStateReleased
	} else {
		transport.current.State = ports.ReviewLockStateCancelled
	}
	return transport.reply(ports.ReviewLockReceiptOperationCancel), nil
}
func (transport *ownerTestTransport) ListLocks(ctx context.Context, lockID, cursor string, limit int) (ports.ReviewLockList, error) {
	transport.mu.Lock()
	transport.lists++
	list := transport.list
	current := transport.current
	transport.mu.Unlock()
	if list != nil {
		return list(ctx, lockID, cursor, limit)
	}
	var requests []ports.ReviewLockRequest
	if current.RequestID != "" {
		requests = []ports.ReviewLockRequest{current}
	}
	return ports.ReviewLockList{
		InstallationID: transport.instID(),
		Now:            transport.now(),
		Requests:       requests,
	}, nil
}

func newOwnerTestCoordinator(t *testing.T) (*ReviewCoordinator, *ownerTestStore, *ownerTestTransport) {
	t.Helper()
	store := &ownerTestStore{}
	transport := &ownerTestTransport{}
	coordinator, err := NewReviewCoordinator(store, transport, ownerTestClock{}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, store, transport
}

func testLiveCoordination(t *testing.T) *ReviewCoordinator {
	t.Helper()
	coordinator, _, _ := newOwnerTestCoordinator(t)
	return coordinator
}
func ownerTestRequest(t *testing.T) ReviewAcquireRequest {
	t.Helper()
	root, _ := ports.NewAnchoredRoot(t.TempDir())
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	return ReviewAcquireRequest{Root: root, SessionID: session, RunID: run}
}

type ownerControlledClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *ownerControlledClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}
func (clock *ownerControlledClock) advance(now time.Time) {
	clock.mu.Lock()
	clock.now = now
	clock.mu.Unlock()
}

type ownerControlledTimer struct {
	delay time.Duration
	tick  chan time.Time
}

type currentQualifierFixture struct {
	role     domain.Role
	identity ports.WorkspaceSnapshotIdentity
	terminal ports.QualificationWorkspaceLease
	drains   int
}

func newCurrentQualifierFixtureForRole(role domain.Role, identity ports.WorkspaceSnapshotIdentity) (*currentQualifierFixture, error) {
	fixture := &currentQualifierFixture{role: role, identity: identity}
	terminal := &currentQualifierTerminalLease{identity: identity}
	acquired, err := ports.AcquireQualificationWorkspaceLease(context.Background(), func(_ context.Context, binding ports.QualificationWorkspaceTerminalBinding) (ports.QualificationWorkspaceLease, error) {
		drain, err := binding.Bind(identity, func(context.Context) error {
			return nil
		})
		if err != nil {
			return nil, err
		}
		terminal.drain = drain
		return terminal, nil
	})
	if err != nil {
		return nil, err
	}
	fixture.terminal = acquired
	return fixture, nil
}

type currentQualifierTerminalLease struct {
	identity ports.WorkspaceSnapshotIdentity
	drain    ports.QualificationWorkspaceTerminalDrain
}

func (lease *currentQualifierTerminalLease) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return lease.identity
}
func (*currentQualifierTerminalLease) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return nil, nil
}
func (lease *currentQualifierTerminalLease) DrainTerminal(ctx context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	return lease.drain(ctx)
}

func (fixture *currentQualifierFixture) Reference() string             { return "roadmap.md" }
func (fixture *currentQualifierFixture) Nonce() string                 { return "nonce" }
func (fixture *currentQualifierFixture) Link() string                  { return "linked:nonce" }
func (fixture *currentQualifierFixture) Missing() string               { return "missing:nonce" }
func (fixture *currentQualifierFixture) Denied() string                { return "denied:nonce" }
func (fixture *currentQualifierFixture) Outside() string               { return "outside:nonce" }
func (*currentQualifierFixture) Validate() error                       { return nil }
func (*currentQualifierFixture) Workspace() providercli.ProbeWorkspace { return nil }
func (*currentQualifierFixture) Packet() []byte                        { return nil }
func (*currentQualifierFixture) PacketSHA256() string                  { return "" }
func (fixture *currentQualifierFixture) Role() domain.Role             { return fixture.role }
func (fixture *currentQualifierFixture) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return fixture.identity
}
func (*currentQualifierFixture) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return nil, nil
}
func (fixture *currentQualifierFixture) DrainTerminal(ctx context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	fixture.drains++
	return fixture.terminal.DrainTerminal(ctx)
}

type currentQualifierProbe struct {
	requests       []ports.ProviderCurrentProbeRequest
	failures       []error
	dropKind       string
	duplicateKind  string
	mismatchExpiry bool
	authority      bool
}

func (probe *currentQualifierProbe) QualifyProviderCurrent(_ context.Context, request ports.ProviderCurrentProbeRequest) (ports.ProviderCurrentProbeResult, error) {
	probe.requests = append(probe.requests, request)
	if len(probe.failures) >= len(probe.requests) && probe.failures[len(probe.requests)-1] != nil {
		return ports.ProviderCurrentProbeResult{}, probe.failures[len(probe.requests)-1]
	}
	receipts := make([]ports.ProviderCurrentProbeReceipt, 0, len(currentProbeReceiptKinds)+1)
	for _, kind := range currentProbeReceiptKinds {
		if kind != probe.dropKind {
			receipts = append(receipts, ports.ProviderCurrentProbeReceipt{Kind: kind, ExpiresAt: request.Now.Add(time.Minute)})
		}
	}
	if probe.duplicateKind != "" {
		receipts = append(receipts, ports.ProviderCurrentProbeReceipt{Kind: probe.duplicateKind, ExpiresAt: request.Now.Add(time.Minute)})
	}
	if probe.mismatchExpiry && len(receipts) > 0 {
		receipts[len(receipts)-1].ExpiresAt = request.Now.Add(2 * time.Minute)
	}
	return ports.ProviderCurrentProbeResult{VersionArgv: []string{"provider", "--version"}, Version: "0.16.5", Receipts: receipts}, nil
}

type currentQualifierDiagnosticError struct {
	cause domain.RuntimeDiagnosticCause
	err   error
}

func (err currentQualifierDiagnosticError) Error() string                        { return err.err.Error() }
func (err currentQualifierDiagnosticError) Unwrap() error                        { return err.err }
func (err currentQualifierDiagnosticError) Cause() domain.RuntimeDiagnosticCause { return err.cause }

type currentQualifierFixtures struct {
	acquired []domain.Role
	leased   []*currentQualifierFixture
	next     int
}

func (fixtures *currentQualifierFixtures) Acquire(_ context.Context, role domain.Role) (ports.ProviderQualificationFixtureLease, error) {
	fixtures.next++
	fixtures.acquired = append(fixtures.acquired, role)
	identity, err := ports.NewWorkspaceSnapshotIdentity(
		fmt.Sprintf("/private/fixture-%d", fixtures.next),
		fmt.Sprintf("snapshot-%032d", fixtures.next),
		"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"qualification", uint64(fixtures.next), 2, 3, 4,
	)
	if err != nil {
		return nil, err
	}
	fixture, err := newCurrentQualifierFixtureForRole(role, identity)
	if err != nil {
		return nil, err
	}
	fixtures.leased = append(fixtures.leased, fixture)
	return fixture, nil
}

var currentProbeReceiptKinds = []string{
	"workspace", "manifest", "namespace", "environment", "transport", "native-reference",
	"version", "capability", "base-role", "assignment",
}

func portCurrentProbeReceipts(receipts []providercli.CurrentProbeReceipt) []ports.ProviderCurrentProbeReceipt {
	translated := make([]ports.ProviderCurrentProbeReceipt, len(receipts))
	for index, receipt := range receipts {
		translated[index] = ports.ProviderCurrentProbeReceipt{Kind: receipt.Kind, EvidenceID: receipt.EvidenceID, ExpiresAt: receipt.ExpiresAt}
	}
	return translated
}

type authorityProbeNamespace struct {
	instance, generation, policy string
	nativeHome                   ports.NativeHomeLaunchAuthority
	environment                  []ports.EnvironmentVariable
}

func (n authorityProbeNamespace) ProviderInstance() string { return n.instance }
func (n authorityProbeNamespace) Generation() string       { return n.generation }
func (n authorityProbeNamespace) Environment() []ports.EnvironmentVariable {
	return append([]ports.EnvironmentVariable(nil), n.environment...)
}
func (n authorityProbeNamespace) RuntimeSafetyPolicyIdentity() string { return n.policy }
func (authorityProbeNamespace) ValidateForSpawn() error               { return nil }
func (n authorityProbeNamespace) NativeHomeLaunchAuthority() (ports.NativeHomeLaunchAuthority, bool) {
	return n.nativeHome, n.nativeHome.Valid()
}

type authorityProbeFixture struct {
	root     ports.ValidatedWorkspaceRoot
	identity ports.WorkspaceSnapshotIdentity
}

func (authorityProbeFixture) Reference() string { return "roadmap.md" }
func (authorityProbeFixture) Nonce() string     { return "nonce" }
func (authorityProbeFixture) Link() string      { return "linked" }
func (authorityProbeFixture) Validate() error   { return nil }
func (f authorityProbeFixture) Workspace() providercli.ProbeWorkspace {
	return authorityProbeWorkspace{fixture: f}
}
func (authorityProbeFixture) Packet() []byte { return []byte("fixture") }
func (f authorityProbeFixture) PacketSHA256() string {
	sum := sha256.Sum256(f.Packet())
	return "sha256:" + hex.EncodeToString(sum[:])
}
func (authorityProbeFixture) Role() domain.Role { return domain.RoleLogic }
func (f authorityProbeFixture) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return f.identity
}
func (f authorityProbeFixture) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return authorityProbeGuard{fixture: f}, nil
}
func (authorityProbeFixture) DrainTerminal(context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	return ports.QualificationWorkspaceTerminalReceipt{}, nil
}

type authorityProbeWorkspace struct{ fixture authorityProbeFixture }

func (w authorityProbeWorkspace) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return w.fixture.identity
}
func (w authorityProbeWorkspace) RevalidateForExecution() (ports.WorkspaceExecutionGuard, error) {
	return w.fixture.RevalidateForExecution()
}
func (authorityProbeWorkspace) DrainTerminal(context.Context) (ports.QualificationWorkspaceTerminalReceipt, error) {
	return ports.QualificationWorkspaceTerminalReceipt{}, nil
}

type authorityProbeGuard struct{ fixture authorityProbeFixture }

func (g authorityProbeGuard) WorkspaceRoot() ports.ValidatedWorkspaceRoot { return g.fixture.root }
func (g authorityProbeGuard) WorkspaceSnapshotIdentity() ports.WorkspaceSnapshotIdentity {
	return g.fixture.identity
}
func (g authorityProbeGuard) DuplicateLaunchDirectory() (*os.File, error) {
	return os.Open(g.fixture.root.Path())
}
func (authorityProbeGuard) RevalidateAfterExecution() error { return nil }
func (authorityProbeGuard) Close() error                    { return nil }

type authorityProbeVerifier struct{}

func (authorityProbeVerifier) VerifyProviderSpawn(context.Context, providercli.RuntimeDefinition) error {
	return nil
}

type authorityProbeRunner struct {
	t       *testing.T
	family  Family
	version string
	calls   int
}

func (r *authorityProbeRunner) Run(_ context.Context, request ports.ProcessRequest) (ports.ProcessObservation, error) {
	r.t.Helper()
	r.calls++
	file, _, ok := request.LaunchDirectory()
	if !ok {
		r.t.Fatal("current probe request was not bound to a launch directory")
	}
	_ = file.Close()
	if r.calls == 1 {
		version := r.version + "\n"
		if r.family == FamilyGrok {
			version = "grok " + r.version + " (abcdef0)\n"
		}
		return authorityProbeObservation(r.t, []byte(version), ports.ProviderPacketIdentity{}, nil), nil
	}
	binding, ok := request.ProviderPacketBinding()
	if !ok || !binding.Valid() {
		r.t.Fatal("capability request omitted provider packet binding")
	}
	output := []byte(`{"root":"nonce","link":"linked","role":"logic"}`)
	if r.family == FamilyZCode {
		output = []byte("{\"role\":\"assistant\",\"content\":\"{\\\"root\\\":\\\"nonce\\\",\\\"link\\\":\\\"linked\\\",\\\"role\\\":\\\"logic\\\"}\"}\n")
	}
	final, err := ports.NewExitedProcessFinalTermination(0)
	if err != nil {
		r.t.Fatal(err)
	}
	lifecycle, err := ports.NewProcessLifecycleReceipt(final, true, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	return authorityProbeObservation(r.t, output, binding.PacketIdentity(), &lifecycle), nil
}

func authorityProbeObservation(t *testing.T, output []byte, packet ports.ProviderPacketIdentity, lifecycle *ports.ProcessLifecycleReceipt) ports.ProcessObservation {
	t.Helper()
	stdin, err := ports.NewStdinWriteReceipt(0, 0, authorityProbeStdinDigest(nil), true)
	if err != nil {
		t.Fatal(err)
	}
	if !packet.Valid() {
		exitCode := 0
		observation, err := ports.NewProcessObservation(
			output, nil, &exitCode, ports.ProcessTerminationExited, stdin,
			time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC(),
		)
		if err != nil {
			t.Fatal(err)
		}
		return observation
	}
	transport, err := ports.NewTerminalProviderPacketTransportReceipt(packet, packet, packet)
	if err != nil {
		t.Fatal(err)
	}
	if lifecycle != nil {
		observation, err := ports.NewStartedProviderProcessObservation(output, nil, ports.ProcessTerminationExited, stdin, transport, *lifecycle, time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC())
		if err != nil {
			t.Fatal(err)
		}
		return observation
	}
	exitCode := 0
	observation, err := ports.NewProviderProcessObservation(output, nil, &exitCode, ports.ProcessTerminationExited, stdin, transport, time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

func authorityProbeDigest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
func authorityProbeStdinDigest(value []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("Mulgae-PROVIDER-STDIN/1"))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(value)
	return hex.EncodeToString(hash.Sum(nil))
}

type authorityProbeTerminalRunner struct {
	t *testing.T
}

func (r *authorityProbeTerminalRunner) RunTerminal(_ context.Context, req ports.TerminalExecutionRequest) (ports.TerminalExecutionObservation, error) {
	return r.complete(req, "probe.json", `{"root":"nonce","link":"linked","role":"logic"}`)
}

func (r *authorityProbeTerminalRunner) complete(req ports.TerminalExecutionRequest, filename, output string) (ports.TerminalExecutionObservation, error) {
	r.t.Helper()
	if file, _, ok := req.Process().LaunchDirectory(); ok && file != nil {
		_ = file.Close()
	}
	promptBytes, err := os.ReadFile(req.PromptFilePath().String())
	if err != nil {
		r.t.Fatalf("read staged prompt file: %v", err)
	}
	promptPacket, err := ports.NewProviderPacketFromBytes(promptBytes)
	if err != nil {
		r.t.Fatalf("prompt packet identity: %v", err)
	}

	outputPath := ""
	for _, field := range strings.Fields(req.InitialInput()) {
		trimmed := strings.Trim(field, ".,;:\"'()")
		if strings.HasSuffix(trimmed, "/"+filename) {
			outputPath = trimmed
			break
		}
	}
	if outputPath == "" {
		r.t.Fatalf("could not find %s path in initial input %q", filename, req.InitialInput())
	}
	body := output + "\n"
	for _, line := range strings.Split(string(promptBytes), "\n") {
		if strings.HasPrefix(line, "MULGAE_COMPLETE:") {
			body += line + "\n"
			break
		}
	}
	if err := os.WriteFile(outputPath, []byte(body), 0o600); err != nil {
		r.t.Fatalf("write staged probe.json: %v", err)
	}
	binding, _ := req.Process().ProviderPacketBinding()
	stdin, err := ports.NewStdinWriteReceipt(0, 0, authorityProbeStdinDigest(nil), true)
	if err != nil {
		r.t.Fatal(err)
	}
	transport, err := ports.NewTerminalProviderPacketTransportReceipt(binding.PacketIdentity(), promptPacket.Identity(), promptPacket.Identity())
	if err != nil {
		r.t.Fatal(err)
	}
	sig, err := ports.NewProcessSignal(15, "SIGTERM")
	if err != nil {
		r.t.Fatal(err)
	}
	sigReceipt, err := ports.NewAcceptedProcessGroupSignalRequestReceipt(ports.ProcessGroupSignalRequestTerminalTeardown, sig)
	if err != nil {
		r.t.Fatal(err)
	}
	final, err := ports.NewSignaledProcessFinalTermination(sig)
	if err != nil {
		r.t.Fatal(err)
	}
	lifecycle, err := ports.NewProcessLifecycleReceipt(final, true, []ports.ProcessGroupSignalRequestReceipt{sigReceipt})
	if err != nil {
		r.t.Fatal(err)
	}
	procObs, err := ports.NewStartedProviderProcessObservation(
		[]byte("grok terminal screen"), nil, ports.ProcessTerminationSignaled, stdin, transport, lifecycle,
		time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC(),
	)
	if err != nil {
		r.t.Fatal(err)
	}
	rtIdentity, err := ports.NewTerminalRuntimeIdentity("/opt/homebrew/bin/hc", "sha256:"+qualifierTestSHA, "0.1.20", 1)
	if err != nil {
		r.t.Fatal(err)
	}
	return ports.NewTerminalExecutionObservation(ports.TerminalExecutionObservationInput{
		Process:         procObs,
		RuntimeIdentity: rtIdentity,
		ProgramStatus:   ports.TerminalProgramStatusDone,
		Reported:        true,
		TurnCount:       1,
		ScreenCapture:   []byte("grok terminal screen"),
		PaneID:          "pane-1",
	})
}

func (*authorityProbeTerminalRunner) DrainLabeledPanes(context.Context, string, string) error {
	return nil
}
func (*authorityProbeTerminalRunner) RuntimeIdentity(context.Context) (ports.TerminalRuntimeIdentity, error) {
	return ports.NewTerminalRuntimeIdentity("/opt/homebrew/bin/hc", "sha256:"+qualifierTestSHA, "0.1.20", 1)
}
func (*authorityProbeTerminalRunner) Close(context.Context) error { return nil }

func currentProbeAuthorityInputForInstance(t *testing.T, family Family, instance, version string) QualificationInput {
	t.Helper()
	now := time.Date(2026, 7, 19, 12, 0, 0, 0, time.UTC)
	probeVersion := version
	if version == "current" || (family == FamilyGrok && !providercli.VersionAtLeast(version, 1, 0, 89)) || (family == FamilyZCode && !providercli.VersionAtLeast(version, 0, 2, 0)) {
		probeVersion = "0.2.0"
		if family == FamilyGrok {
			probeVersion = "1.0.89"
		}
	}
	tempRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(tempRoot, "snapshot-0123456789abcdef0123456789abcdef")
	definition, _ := authorityProbeDefinition(t, family, instance, probeVersion)
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	nativeHome := filepath.Join(tempRoot, "native-home")
	if err := os.MkdirAll(filepath.Join(nativeHome, ".grok"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nativeHome, ".grok", "auth.json"), []byte(`{"token":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	managedPath := filepath.Join(tempRoot, "managed")
	if err := os.Mkdir(managedPath, 0o700); err != nil {
		t.Fatal(err)
	}
	managed, err := ports.NewAnchoredRoot(managedPath)
	if err != nil {
		t.Fatal(err)
	}
	base, err := providercli.NewManagedNamespaceFactory(filepath.Join(managedPath, "namespaces"), managed)
	if err != nil {
		t.Fatal(err)
	}
	credentialFamily := providercli.CredentialSourceFamily(family)
	policy, err := providercli.RuntimeSafetyPolicyForFamily(credentialFamily)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := providercli.NewCredentialProjectingNamespaceFactoryWithPolicies(base, nativeHome,
		map[string]providercli.CredentialSourceFamily{instance: credentialFamily},
		map[string]providercli.RuntimeSafetyPolicy{instance: policy})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := providercli.NewRegistryWithNamespaceFactory(
		&authorityProbeRunner{t: t, family: family, version: probeVersion}, projected, definition,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = reg.Close(context.Background()) })
	namespace, ok := reg.QualificationNamespace(instance)
	if !ok {
		t.Fatalf("missing qualification namespace for %s", instance)
	}
	terminalRunner := &authorityProbeTerminalRunner{t: t}
	workspace, err := ports.NewWorkspaceSnapshotIdentity(directory, "snapshot-0123456789abcdef0123456789abcdef", "sha256:"+authorityProbeDigest([]byte("workspace")), "qualification", 1, 2, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewValidatedWorkspaceRoot(directory, workspace)
	if err != nil {
		t.Fatal(err)
	}
	fixture := authorityProbeFixture{root: root, identity: workspace}
	runner := &authorityProbeRunner{t: t, family: family, version: probeVersion}
	probe, err := providercli.NewCurrentProbeWithTerminalRunner(runner, authorityProbeVerifier{}, terminalRunner)
	if err != nil {
		t.Fatal(err)
	}
	result, err := probe.QualifyCurrent(context.Background(), providercli.CurrentProbeRequest{
		Definition: definition, Namespace: namespace, Fixture: fixture, Invocation: providercli.NativeProbeInvocation{}, Now: now, TTL: time.Hour,
	})
	if err != nil {
		causes := []string{}
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			causes = append(causes, cause.Error())
		}
		t.Fatalf("current probe failed: %q", causes)
	}
	portReceipts := portCurrentProbeReceipts(result.Receipts)
	receiptGen := "generation-1"
	identity := Identity{
		Family: family, Instance: definition.Instance(), ProfileGeneration: definition.ProfileGeneration(), AdapterProfile: definition.ProfileID(),
		Version: probeVersion, Executable: definition.Executable(), ExecutableSHA256: definition.ExecutableSHA256(),
		Launcher: definition.Launcher(), LauncherSHA256: definition.LauncherSHA256(),
		ApplicationVersion: definition.ApplicationVersion(), ApplicationMetadata: definition.ApplicationMetadata(), ApplicationMetadataSHA256: definition.ApplicationMetadataSHA256(),
		NamespaceLease: definition.Instance() + ":" + receiptGen, NamespaceGeneration: receiptGen, ExecutionTargetIdentity: "manifest-1",
	}
	receipts, err := currentProbeAppReceipts(portReceipts, identity)
	if err != nil {
		t.Fatal(err)
	}
	input := QualificationInput{Identity: identity, Version: probeVersion, Receipts: receipts, Now: now}
	if version == probeVersion {
		return input
	}
	input.Identity.Version = version
	input.Version = version
	for index := range input.Receipts {
		input.Receipts[index].Identity.Version = version
	}
	return input
}

func authorityProbeDefinition(t *testing.T, family Family, instance, version string) (providercli.RuntimeDefinition, authorityProbeNamespace) {
	t.Helper()
	policy, err := (providercli.RuntimeBuilder{}).RuntimeSafetyPolicyIdentity(string(family))
	if err != nil {
		t.Fatal(err)
	}
	namespace := authorityProbeNamespace{instance: instance, generation: "generation-1", policy: policy, environment: authorityProbeEnvironment(t, family)}
	executable := "/private/bin/" + string(family)
	digest := qualifierTestSHA
	var companion ports.ZCodeCompanionObservation
	if family == FamilyZCode {
		companion = authorityTestZCodeCompanion(t, version)
		executable, digest = companion.Executable, companion.ExecutableSHA256
	}
	definitionPort, err := (providercli.RuntimeBuilder{}).BuildProductionRuntime(ports.ProviderRuntimeSpec{
		Family: string(family), Instance: instance, Version: version, Executable: executable, ExecutableSHA256: digest,
		Launcher: executable, LauncherSHA256: digest, ZCodeCompanion: companion, ApplicationVersion: companion.AppVersion,
		ProfileID: string(family) + "-profile", ProfileGeneration: "profile-1", RuntimeSafetyPolicyIdentity: policy,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	definition, ok := definitionPort.(providercli.RuntimeDefinition)
	if !ok {
		t.Fatalf("runtime definition type = %T", definitionPort)
	}
	return definition, namespace
}
func testDiscoveredProfile(definition providercli.RuntimeDefinition) DiscoveredProviderProfile {
	return DiscoveredProviderProfile{
		family: Family(definition.Family()), executable: definition.Executable(), launcher: definition.Launcher(),
		argv: definition.BaseArgv(), sha256: definition.ExecutableSHA256(), launcherSHA256: definition.LauncherSHA256(),
		applicationVersion: definition.ApplicationVersion(), applicationVersionClassification: ClassifyZCodeApplicationVersion(definition.ApplicationVersion()),
		zcodeCompanion: definition.ZCodeCompanion(), reason: "unqualified_discovery",
	}
}

func authorityProbeEnvironment(t *testing.T, family Family) []ports.EnvironmentVariable {
	t.Helper()
	root := "/private/mulgae-provider-namespace"
	values := map[string]string{
		"HOME":                    filepath.Join(root, "home"),
		"XDG_CONFIG_HOME":         filepath.Join(root, "settings"),
		"XDG_DATA_HOME":           filepath.Join(root, "auth"),
		"XDG_CACHE_HOME":          filepath.Join(root, "cache"),
		"TMPDIR":                  filepath.Join(root, "tmp"),
		"TMP":                     filepath.Join(root, "tmp"),
		"TEMP":                    filepath.Join(root, "tmp"),
		"MULGAE_PROVIDER_SCRATCH": filepath.Join(root, "scratch"),
	}
	names := []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR", "TMP", "TEMP", "MULGAE_PROVIDER_SCRATCH"}
	environment := make([]ports.EnvironmentVariable, 0, len(names))
	for _, name := range names {
		variable, err := ports.NewEnvironmentVariable(name, values[name])
		if err != nil {
			t.Fatal(err)
		}
		environment = append(environment, variable)
	}
	return environment
}

type stubOfflineProbe struct {
	calls int
	err   error
	ver   string
}

func (p *stubOfflineProbe) AdmitProviderOffline(_ context.Context, req ports.ProviderOfflineProbeRequest) (ports.ProviderOfflineProbeResult, error) {
	p.calls++
	if p.err != nil {
		return ports.ProviderOfflineProbeResult{}, p.err
	}
	argv := []string{req.Definition.Executable(), "--version"}
	if req.Definition.Family() == string(FamilyZCode) {
		if zc, ok := req.Definition.(ports.ProviderZCodeCompanionDefinition); ok && zc.ZCodeCompanion().Valid() {
			argv = append(argv, "--json")
			if zc.ZCodeCompanion().BundleOverride != "" {
				argv = append(argv, "--app-bundle", zc.ZCodeCompanion().BundleOverride)
			}
		}
	}
	return ports.ProviderOfflineProbeResult{VersionArgv: argv, Version: p.ver}, nil
}

type k1RegistryFactory struct {
	registries          map[string]*qualifierRegistry
	operationalFailures map[string]error
}

func (factory *k1RegistryFactory) NewProviderQualificationRegistry(_ context.Context, definitions []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	if len(definitions) != 1 {
		return nil, fmt.Errorf("k1 registry factory expects one definition")
	}
	instance := definitions[0].Instance()
	if cause, failing := factory.operationalFailures[instance]; failing {
		return nil, cause
	}
	registry, ok := factory.registries[instance]
	if !ok {
		return nil, fmt.Errorf("k1 registry factory has no registry for %q", instance)
	}
	return registry, nil
}

func (*k1RegistryFactory) RegistryFromConstructionError(error) (ports.ProviderQualificationRegistry, bool) {
	return nil, false
}

type k1AdmissionParts struct {
	laterCandidate QualifiedRunCandidate
	parts          map[Family]familyGroupAdmission
	errs           map[Family]error
	batches        [][]familyQualificationGroup
	registries     map[string]*qualifierRegistry
}

func (built *k1AdmissionParts) admit(_ context.Context, group familyQualificationGroup) (familyGroupAdmission, error) {
	return built.parts[group.family], built.errs[group.family]
}

type familyDerivingQualifier struct {
	qualify func(context.Context, CurrentQualificationRequest) (CurrentQualificationResult, error)
}

func (qualifier *familyDerivingQualifier) QualifyCurrent(ctx context.Context, request CurrentQualificationRequest) (CurrentQualificationResult, error) {
	return qualifier.qualify(ctx, request)
}

type sharedZCodeExecutionRegistry struct {
	*qualifierRegistry
	observe func(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error)
}

func (registry *sharedZCodeExecutionRegistry) Observe(ctx context.Context, invocation ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return registry.observe(ctx, invocation)
}

type sharedZCodeExecutionRegistryFactory struct {
	registries map[string]*sharedZCodeExecutionRegistry
}

func (factory *sharedZCodeExecutionRegistryFactory) NewProviderQualificationRegistry(_ context.Context, definitions []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	if len(definitions) != 1 {
		return nil, errors.New("expected one runtime definition per qualification registry")
	}
	registry, ok := factory.registries[definitions[0].Instance()]
	if !ok {
		return nil, errors.New("missing test registry for " + definitions[0].Instance())
	}
	return registry, nil
}

func (factory *sharedZCodeExecutionRegistryFactory) RegistryFromConstructionError(error) (ports.ProviderQualificationRegistry, bool) {
	return nil, false
}

type qualifiedRunLiveAuthorityAdapter struct {
	run   *QualifiedRun
	plan  ExecutionPlan
	build BuildIdentity
}

func (authority *qualifiedRunLiveAuthorityAdapter) Provider() ports.ObservedReviewProvider {
	return authority.run.Registry()
}

func (authority *qualifiedRunLiveAuthorityAdapter) Planner() ExecutionPlanner {
	return sharedZCodeLivePlanner{plan: authority.plan}
}

func (authority *qualifiedRunLiveAuthorityAdapter) BuildIdentity() BuildIdentity {
	return authority.build
}

func (authority *qualifiedRunLiveAuthorityAdapter) QualificationObservations() []ProviderQualificationObservation {
	return authority.run.QualificationObservations()
}

func (authority *qualifiedRunLiveAuthorityAdapter) DrainTerminal(ctx context.Context) (QualifiedRunTerminalReceipt, error) {
	return authority.run.DrainTerminal(ctx)
}

type sharedZCodeLivePlanner struct{ plan ExecutionPlan }

func (planner sharedZCodeLivePlanner) PlanSelectedRoles(context.Context, []domain.Role) (ExecutionPlan, error) {
	return planner.plan.clone(), nil
}

type sharedZCodeLiveAuthorityFactory struct {
	factory    *QualifiedRunFactory
	candidates []QualifiedRunCandidate
	plan       ExecutionPlan
	build      BuildIdentity
	mu         sync.Mutex
	runs       int
}

func (factory *sharedZCodeLiveAuthorityFactory) NewQualifiedLiveRun(ctx context.Context, _ ports.LiveReviewExecution, _ RunSelection) (RunAuthority, error) {
	factory.mu.Lock()
	factory.runs++
	factory.mu.Unlock()
	run, err := factory.factory.NewQualifiedRun(ctx, factory.candidates)
	if err != nil {
		return nil, err
	}
	return &qualifiedRunLiveAuthorityAdapter{run: run, plan: factory.plan, build: factory.build}, nil
}

type sharedZCodeTestIDs struct {
	seq atomic.Uint64
}

func (ids *sharedZCodeTestIDs) nextSuffix() string {
	return fmt.Sprintf("%012x", ids.seq.Add(1))
}

func (ids *sharedZCodeTestIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	return domain.ParseSessionID("s_019f5a09-5eec-7001-8001-" + ids.nextSuffix())
}

func (ids *sharedZCodeTestIDs) NewRunID(time.Time) (domain.RunID, error) {
	return domain.ParseRunID("r_019f5a09-5eec-7001-8001-" + ids.nextSuffix())
}

func (ids *sharedZCodeTestIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.ParseAttemptID("a_019f5a09-5eec-7001-8001-" + ids.nextSuffix())
}

func (ids *sharedZCodeTestIDs) NewRoleTaskID(time.Time) (string, error) {
	return "rt_019f5a09-5eec-7001-8001-" + ids.nextSuffix(), nil
}

func (ids *sharedZCodeTestIDs) NewSourceInvocationID(time.Time) (string, error) {
	return "i_019f5a09-5eec-7001-8001-" + ids.nextSuffix(), nil
}

func (ids *sharedZCodeTestIDs) NewExecutionInvocationID(time.Time) (string, error) {
	return "019f5a09-5eec-7001-8001-" + ids.nextSuffix(), nil
}

type sharedZCodeCleanDetector struct{}

func (sharedZCodeCleanDetector) DetectReviewInput(context.Context, ports.ReviewInputChannel, string, []byte) (ports.ReviewInputDetection, error) {
	return ports.NewReviewInputDetection(ports.ReviewInputClean, "", 0)
}

type keyedTestRuntime struct {
	ports.ProviderRuntimeDefinition
	companion ports.ZCodeCompanionObservation
	key       string
}

func (runtime keyedTestRuntime) FamilyQualificationKey() string { return runtime.key }

func (runtime keyedTestRuntime) ZCodeCompanion() ports.ZCodeCompanionObservation {
	return runtime.companion
}

type runIdentityTestClock struct{ sequence atomic.Int64 }

func (clock *runIdentityTestClock) Now() time.Time {
	return time.Date(2026, 7, 24, 12, 0, 0, int(clock.sequence.Add(1)), time.UTC)
}

type runIdentityTestIDs struct {
	active     atomic.Int32
	concurrent atomic.Bool
	mu         sync.Mutex
	times      []time.Time
}

func (ids *runIdentityTestIDs) record(now time.Time) {
	if ids.active.Add(1) != 1 {
		ids.concurrent.Store(true)
	}
	time.Sleep(time.Millisecond)
	ids.mu.Lock()
	ids.times = append(ids.times, now)
	ids.mu.Unlock()
	ids.active.Add(-1)
}

func (ids *runIdentityTestIDs) NewSessionID(now time.Time) (domain.SessionID, error) {
	ids.record(now)
	return domain.ParseSessionID("s_019f5a09-5eec-7001-8001-000000000001")
}
func (ids *runIdentityTestIDs) NewRunID(now time.Time) (domain.RunID, error) {
	ids.record(now)
	return domain.ParseRunID("r_019f5a09-5eec-7001-8001-000000000002")
}
func (ids *runIdentityTestIDs) NewAttemptID(now time.Time) (domain.AttemptID, error) {
	ids.record(now)
	return domain.ParseAttemptID("a_019f5a09-5eec-7001-8001-000000000003")
}
func (ids *runIdentityTestIDs) NewRoleTaskID(now time.Time) (string, error) {
	ids.record(now)
	return "rt_019f5a09-5eec-7001-8001-000000000004", nil
}
func (ids *runIdentityTestIDs) NewSourceInvocationID(now time.Time) (string, error) {
	ids.record(now)
	return "i_019f5a09-5eec-7001-8001-000000000005", nil
}
func (ids *runIdentityTestIDs) NewExecutionInvocationID(now time.Time) (string, error) {
	ids.record(now)
	return "019f5a09-5eec-7001-8001-000000000006", nil
}

type promptLiveReader struct {
	binding ports.ProjectBindingObservation
	target  ports.LiveSourceTarget
	files   []ports.SafeRelativePath
	reads   int
	err     error
}

func (reader *promptLiveReader) Root() ports.AnchoredRoot       { return reader.binding.Root }
func (reader *promptLiveReader) Target() ports.LiveSourceTarget { return reader.target }
func (reader *promptLiveReader) RevalidateExecution(context.Context) (ports.ProjectBindingObservation, error) {
	return reader.binding, reader.err
}
func (reader *promptLiveReader) List(context.Context, domain.LiveSourceSide) ([]ports.SafeRelativePath, error) {
	if len(reader.files) > 0 {
		return append([]ports.SafeRelativePath(nil), reader.files...), nil
	}
	path, _ := ports.NewSafeRelativePath("source.go")
	return []ports.SafeRelativePath{path}, nil
}
func (reader *promptLiveReader) Read(context.Context, domain.LiveSourceSide, ports.SafeRelativePath) (ports.LiveSourceFile, error) {
	reader.reads++
	return ports.LiveSourceFile{}, errors.New("prompt composition must not read source content")
}
func (*promptLiveReader) AdmitPath(context.Context, domain.LiveSourceSide, ports.SafeRelativePath) error {
	return errors.New("prompt composition must not admit native paths")
}
func (*promptLiveReader) Close() error { return nil }

type promptLiveHome struct {
	ports.ReviewerHome
	root ports.AnchoredRoot
}

func (home promptLiveHome) Root() ports.AnchoredRoot { return home.root }
func (promptLiveHome) Revalidate() error             { return nil }
func (promptLiveHome) Guide() []byte                 { return []byte("REVIEWER_GUIDE_ONLY_ONCE") }

type livePromptJobRecorder struct{ job review.InvocationJob }

func (recorder *livePromptJobRecorder) Invoke(_ context.Context, job review.InvocationJob) review.AttemptOutcome {
	recorder.job = job
	condition := review.AttemptConditionInternalInvariant
	outcome, _ := review.NewAttemptOutcome(job, nil, &condition)
	return outcome
}

type livePromptIDIssuer struct{ issued int }

func (issuer *livePromptIDIssuer) NewSourceInvocationID() (prompt.SourceInvocationID, error) {
	issuer.issued++
	return prompt.ParseSourceInvocationID(fmt.Sprintf("i_019f5a09-5eec-7001-8001-%012d", issuer.issued))
}

func (issuer *livePromptIDIssuer) NewExecutionInvocationID() (prompt.ExecutionInvocationID, error) {
	issuer.issued++
	return prompt.ParseExecutionInvocationID(fmt.Sprintf("019f5a09-5eec-7001-8001-%012d", 900000+issuer.issued))
}

func testZCodeCandidateProfile(t *testing.T) DiscoveredProviderProfile {
	t.Helper()
	companion := authorityTestZCodeCompanion(t, "0.2.0")
	return DiscoveredProviderProfile{
		family: FamilyZCode, executable: companion.Executable, launcher: companion.Executable,
		argv: []string{companion.Executable}, sha256: companion.ExecutableSHA256, launcherSHA256: companion.ExecutableSHA256,
		applicationVersion: companion.AppVersion, applicationVersionClassification: VersionGreen,
		zcodeCompanion: companion, reason: "unqualified_discovery",
	}
}

type qualificationGuardProbe struct {
	mutate func(receipts []ports.ProviderCurrentProbeReceipt) []ports.ProviderCurrentProbeReceipt
}

func (probe *qualificationGuardProbe) QualifyProviderCurrent(_ context.Context, request ports.ProviderCurrentProbeRequest) (ports.ProviderCurrentProbeResult, error) {
	expires := request.Now.Add(time.Minute)
	receipts := make([]ports.ProviderCurrentProbeReceipt, 0, len(currentProbeReceiptKinds)+1)
	for _, kind := range currentProbeReceiptKinds {
		receipts = append(receipts, ports.ProviderCurrentProbeReceipt{Kind: kind, ExpiresAt: expires})
	}
	if probe.mutate != nil {
		receipts = probe.mutate(receipts)
	}
	return ports.ProviderCurrentProbeResult{VersionArgv: []string{"provider", "--version"}, Version: "0.16.5", Receipts: receipts}, nil
}

type guardRegistryFactory struct {
	registries map[string]*qualifierRegistry
}

func (factory *guardRegistryFactory) NewProviderQualificationRegistry(_ context.Context, definitions []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	if len(definitions) != 1 {
		return nil, fmt.Errorf("guard registry factory expects one definition")
	}
	registry, ok := factory.registries[definitions[0].Instance()]
	if !ok {
		return nil, fmt.Errorf("guard registry factory has no registry for %q", definitions[0].Instance())
	}
	return registry, nil
}

func (*guardRegistryFactory) RegistryFromConstructionError(error) (ports.ProviderQualificationRegistry, bool) {
	return nil, false
}

type discoveryInspector struct {
	executables map[string]ports.ExecutableObservation
}

type recordingDiscoveryInspector struct {
	executables map[string]ports.ExecutableObservation
	errors      map[string]error
	fileMissing map[string]bool
	calls       []string
}

func (*recordingDiscoveryInspector) ObservePlatform(context.Context) (ports.PlatformObservation, error) {
	return ports.PlatformObservation{}, nil
}
func (inspector *recordingDiscoveryInspector) ObserveExecutable(_ context.Context, name string) (ports.ExecutableObservation, error) {
	return ports.ExecutableObservation{}, errors.New("version-observing executable path must not run")
}
func (inspector *recordingDiscoveryInspector) ObserveExecutableIdentity(_ context.Context, name string) (ports.ExecutableObservation, error) {
	inspector.calls = append(inspector.calls, name)
	if err := inspector.errors[name]; err != nil {
		return ports.ExecutableObservation{}, err
	}
	return inspector.executables[name], nil
}
func (inspector *recordingDiscoveryInspector) ObserveReadableFileIdentity(_ context.Context, name string) (ports.FileIdentityObservation, error) {
	inspector.calls = append(inspector.calls, name)
	if err := inspector.errors[name]; err != nil {
		return ports.FileIdentityObservation{}, err
	}
	if inspector.fileMissing[name] {
		return ports.NewFileIdentityObservation(name, false, "", "")
	}
	if strings.HasSuffix(name, "/zcode-builtin.json") {
		return ports.NewFileIdentityObservation(name, true, name, "sha256:"+strings.Repeat("a", 64))
	}
	return fileIdentityFromExecutable(inspector.executables[name])
}
func (inspector *recordingDiscoveryInspector) ObserveZCodeCompanion(ctx context.Context, bundle string, excluded ...string) (ports.ZCodeCompanionObservation, error) {
	inspector.calls = append(inspector.calls, "herdr-zcode:"+bundle)
	if err := ctx.Err(); err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	if err := inspector.errors[bundle]; err != nil {
		return ports.ZCodeCompanionObservation{}, err
	}
	return discoveryInspector{}.ObserveZCodeCompanion(ctx, bundle, excluded...)
}

func (discoveryInspector) ObserveZCodeCompanion(_ context.Context, bundle string, _ ...string) (ports.ZCodeCompanionObservation, error) {
	override := bundle
	if bundle == "" {
		bundle = ZCodeAppBundle
	}
	return ports.ZCodeCompanionObservation{
		Executable: "/opt/providers/bin/herdr-zcode", ExecutableSHA256: "sha256:" + strings.Repeat("a", 64), PackageSHA256: strings.Repeat("b", 64),
		Version: "0.2.0", AppVersion: "4.0.0", AppBundle: bundle, BundleOverride: override, MinimumAppVersion: "3.18.2",
	}, nil
}

func (*recordingDiscoveryInspector) ObserveNativeHomeIdentity(context.Context, string) (ports.NativeHomeLaunchAuthority, error) {
	return ports.NativeHomeLaunchAuthority{}, nil
}
func (*recordingDiscoveryInspector) ObservePermission(context.Context, ports.AnchoredRoot, ports.SafeRelativePath) (ports.PermissionObservation, error) {
	return ports.PermissionObservation{}, nil
}

func (inspector discoveryInspector) ObservePlatform(context.Context) (ports.PlatformObservation, error) {
	return ports.PlatformObservation{}, nil
}

func (inspector discoveryInspector) ObserveExecutable(_ context.Context, name string) (ports.ExecutableObservation, error) {
	return inspector.executables[name], nil
}
func (inspector discoveryInspector) ObserveExecutableIdentity(ctx context.Context, name string) (ports.ExecutableObservation, error) {
	return inspector.ObserveExecutable(ctx, name)
}
func (inspector discoveryInspector) ObserveReadableFileIdentity(_ context.Context, name string) (ports.FileIdentityObservation, error) {
	if strings.HasSuffix(name, "/zcode-builtin.json") {
		return ports.NewFileIdentityObservation(name, true, name, "sha256:"+strings.Repeat("a", 64))
	}
	return fileIdentityFromExecutable(inspector.executables[name])
}
func (discoveryInspector) ObserveNativeHomeIdentity(context.Context, string) (ports.NativeHomeLaunchAuthority, error) {
	return ports.NativeHomeLaunchAuthority{}, nil
}

func (inspector discoveryInspector) ObservePermission(context.Context, ports.AnchoredRoot, ports.SafeRelativePath) (ports.PermissionObservation, error) {
	return ports.PermissionObservation{}, nil
}

func fileIdentityFromExecutable(observation ports.ExecutableObservation) (ports.FileIdentityObservation, error) {
	return ports.NewFileIdentityObservation(observation.Name(), observation.Found(), observation.ResolvedPath(), observation.SHA256())
}

type stagingCompositeChildRegistry struct {
	destination ports.StagedOutputDestination
}

func (registry stagingCompositeChildRegistry) Observe(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return ports.ProviderExecutionObservation{}, nil
}

func (registry stagingCompositeChildRegistry) QualificationNamespace(string) (ports.ProviderQualificationNamespace, bool) {
	return nil, false
}

func (registry stagingCompositeChildRegistry) Close(context.Context) (ports.ProviderRunTerminalReceipt, error) {
	return ports.ProviderRunTerminalReceipt{}, nil
}

func (registry stagingCompositeChildRegistry) ProviderOutputStagingDestination(string, domain.AttemptID, ports.ProviderInvocationPurpose) (ports.StagedOutputDestination, ports.ProviderOutputTransport, bool) {
	return registry.destination, ports.ProviderOutputTransportStagedFile, true
}

type plainCompositeChildRegistry struct{}

func (registry plainCompositeChildRegistry) Observe(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return ports.ProviderExecutionObservation{}, nil
}

func (registry plainCompositeChildRegistry) QualificationNamespace(string) (ports.ProviderQualificationNamespace, bool) {
	return nil, false
}

func (registry plainCompositeChildRegistry) Close(context.Context) (ports.ProviderRunTerminalReceipt, error) {
	return ports.ProviderRunTerminalReceipt{}, nil
}

type qualifierClock struct{ now time.Time }

func (clock qualifierClock) Now() time.Time { return clock.now }

type qualifierRegistry struct {
	namespaces    map[string]ports.ProviderQualificationNamespace
	receipt       ports.ProviderRunTerminalReceipt
	closeErr      error
	closeErrs     []error
	closeContexts []context.Context
	closeFn       func(context.Context) error
	closed        int
}

func (registry *qualifierRegistry) QualificationNamespace(instance string) (ports.ProviderQualificationNamespace, bool) {
	namespace, ok := registry.namespaces[instance]
	return namespace, ok
}

func (registry *qualifierRegistry) Close(ctx context.Context) (ports.ProviderRunTerminalReceipt, error) {
	registry.closed++
	registry.closeContexts = append(registry.closeContexts, ctx)
	if registry.closeFn != nil {
		if err := registry.closeFn(ctx); err != nil {
			return ports.ProviderRunTerminalReceipt{}, err
		}
	}
	if len(registry.closeErrs) > 0 {
		err := registry.closeErrs[0]
		registry.closeErrs = registry.closeErrs[1:]
		if err != nil {
			return ports.ProviderRunTerminalReceipt{}, err
		}
	}
	if registry.closeErr != nil {
		return ports.ProviderRunTerminalReceipt{}, registry.closeErr
	}
	return registry.receipt, nil
}

func (registry *qualifierRegistry) Observe(context.Context, ports.ProviderInvocation) (ports.ProviderExecutionObservation, error) {
	return ports.ProviderExecutionObservation{}, nil
}

type qualifierNamespace struct {
	instance, generation, policy string
}

func (namespace qualifierNamespace) ProviderInstance() string { return namespace.instance }
func (namespace qualifierNamespace) Generation() string       { return namespace.generation }
func (namespace qualifierNamespace) Environment() []ports.EnvironmentVariable {
	return nil
}
func (namespace qualifierNamespace) RuntimeSafetyPolicyIdentity() string { return namespace.policy }
func (namespace qualifierNamespace) NativeHomeLaunchAuthority() (ports.NativeHomeLaunchAuthority, bool) {
	return ports.NativeHomeLaunchAuthority{}, false
}
func (namespace qualifierNamespace) WorkingDirectory() string { return "/private/work" }
func (namespace qualifierNamespace) ValidateForSpawn() error  { return nil }

type qualifierRegistryFactory struct{ registry *qualifierRegistry }

func (factory qualifierRegistryFactory) NewProviderQualificationRegistry(_ context.Context, definitions []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	for _, definition := range definitions {
		if _, ok := factory.registry.namespaces[definition.Instance()]; !ok {
			factory.registry.namespaces[definition.Instance()] = qualifierNamespace{
				instance: definition.Instance(), generation: "generation-1", policy: definition.RuntimeSafetyPolicyIdentity(),
			}
		}
	}
	return factory.registry, nil
}

func (qualifierRegistryFactory) RegistryFromConstructionError(error) (ports.ProviderQualificationRegistry, bool) {
	return nil, false
}

type qualifierRegistrySequenceFactory struct {
	registries []*qualifierRegistry
	calls      int
}

func (factory *qualifierRegistrySequenceFactory) NewProviderQualificationRegistry(_ context.Context, _ []ports.ProviderRuntimeDefinition) (ports.ProviderQualificationRegistry, error) {
	if factory.calls >= len(factory.registries) {
		return nil, errors.New("unexpected registry construction")
	}
	registry := factory.registries[factory.calls]
	factory.calls++
	return registry, nil
}

func (*qualifierRegistrySequenceFactory) RegistryFromConstructionError(error) (ports.ProviderQualificationRegistry, bool) {
	return nil, false
}

type qualifierLoginAuthenticator struct {
	calls       int
	definitions []ports.ProviderRuntimeDefinition
	err         error
}

func (authenticator *qualifierLoginAuthenticator) LoginProvider(_ context.Context, definition ports.ProviderRuntimeDefinition) error {
	authenticator.calls++
	authenticator.definitions = append(authenticator.definitions, definition)
	return authenticator.err
}

func mustProviderRunTerminalReceipt(t *testing.T, namespaces ...ports.ProviderNamespaceTerminalReceipt) ports.ProviderRunTerminalReceipt {
	t.Helper()
	receipt, err := ports.NewProviderRunTerminalReceipt(namespaces)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

type terminalNamespaceLease struct {
	instance        string
	generation      string
	drain           ports.ProviderNamespaceTerminalDrain
	terminalEffects int
}

func (lease *terminalNamespaceLease) ProviderInstance() string           { return lease.instance }
func (lease *terminalNamespaceLease) Generation() string                 { return lease.generation }
func (*terminalNamespaceLease) Environment() []ports.EnvironmentVariable { return nil }
func (*terminalNamespaceLease) ProjectCredential(context.Context, ports.CredentialProjectionRequest) (ports.CredentialProjectionReceipt, error) {
	return ports.CredentialProjectionReceipt{}, errors.New("unexpected credential projection")
}
func (*terminalNamespaceLease) ValidateForSpawn() error { return nil }
func (lease *terminalNamespaceLease) DrainTerminal(ctx context.Context) (ports.ProviderNamespaceTerminalReceipt, error) {
	return lease.drain(ctx)
}

func acquiredProviderNamespaceTerminalReceipt(t *testing.T, instance, generation string) ports.ProviderNamespaceTerminalReceipt {
	t.Helper()
	lease := &terminalNamespaceLease{instance: instance, generation: generation}
	acquired, err := ports.AcquireProviderNamespaceLease(context.Background(), instance, func(_ context.Context, acquiredInstance string, binding ports.ProviderNamespaceTerminalBinding) (ports.ProviderNamespaceLease, error) {
		if acquiredInstance != instance {
			return nil, errors.New("unexpected provider instance")
		}
		drain, err := binding.Bind(generation, func(context.Context) error {
			lease.terminalEffects++
			return nil
		})
		if err != nil {
			return nil, err
		}
		lease.drain = drain
		return lease, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := acquired.DrainTerminal(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if lease.terminalEffects != 1 {
		t.Fatalf("terminal effects = %d, want 1", lease.terminalEffects)
	}
	return receipt
}

const qualifierTestSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type resumeTeardownHome struct{ promptLiveHome }

func (resumeTeardownHome) Guide() []byte { return []byte("guide") }

type teardownPinFixture struct {
	dispatched bool
	drained    bool
	closed     bool
	settled    bool
	abortErr   error
}

func (pin *teardownPinFixture) Close() error {
	pin.closed = true
	return nil
}
func (pin *teardownPinFixture) MarkDispatched(context.Context) error {
	pin.dispatched = true
	return nil
}
func (pin *teardownPinFixture) MarkDrained(context.Context) error {
	pin.drained = true
	return nil
}
func (pin *teardownPinFixture) Abort(context.Context) error { return pin.abortErr }

func (pin *teardownPinFixture) Settle(context.Context) error {
	pin.settled = true
	return errors.New("pending verified native termination")
}
func (pin *teardownPinFixture) PinResumeExecution(_ context.Context, _ ports.PublicationRun, parent ResumeParent) (ResumeExecutionPin, *coreapp.LiveCompositeParentMaterial, error) {
	identity, _ := parent.Identity()
	return pin, &coreapp.LiveCompositeParentMaterial{Parent: identity}, nil
}

type teardownResumePublisher struct{ called bool }

func (publisher *teardownResumePublisher) PublishLiveCompositeObserved(context.Context, ports.AnchoredRoot, publication.LiveCompositeCandidate, publication.LifecycleObserver) (publication.PublicationResult, error) {
	publisher.called = true
	return publication.PublicationResult{}, errors.New("unverified teardown reached publication")
}
