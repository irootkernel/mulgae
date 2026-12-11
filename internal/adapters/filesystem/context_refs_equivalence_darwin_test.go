//go:build darwin && arm64

package filesystem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/clean"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// exemptComparison walks two values, unexported fields included, and records
// every leaf that differs after normalize. Byte slices and strings are
// compared as normalized text; funcs and channels only by nil-ness.
type exemptComparison struct {
	normalize func(string) string
	diffs     []string
	seen      map[[2]uintptr]bool
}

func (c *exemptComparison) compare(path string, a, b reflect.Value) {
	if a.IsValid() != b.IsValid() {
		c.diffs = append(c.diffs, path+": validity")
		return
	}
	if !a.IsValid() {
		return
	}
	if a.Type() != b.Type() {
		c.diffs = append(c.diffs, fmt.Sprintf("%s: type %s != %s", path, a.Type(), b.Type()))
		return
	}
	switch a.Kind() {
	case reflect.Pointer, reflect.Interface:
		if a.IsNil() != b.IsNil() {
			c.diffs = append(c.diffs, path+": nil-ness")
			return
		}
		if a.IsNil() {
			return
		}
		if a.Kind() == reflect.Pointer {
			key := [2]uintptr{a.Pointer(), b.Pointer()}
			if c.seen[key] {
				return
			}
			c.seen[key] = true
		}
		c.compare(path, a.Elem(), b.Elem())
	case reflect.Struct:
		for index := range a.NumField() {
			c.compare(path+"."+a.Type().Field(index).Name, a.Field(index), b.Field(index))
		}
	case reflect.Slice, reflect.Array:
		if a.Type().Elem().Kind() == reflect.Uint8 && a.Kind() == reflect.Slice {
			c.text(path, string(a.Bytes()), string(b.Bytes()))
			return
		}
		if a.Len() != b.Len() {
			c.diffs = append(c.diffs, fmt.Sprintf("%s: length %d != %d", path, a.Len(), b.Len()))
			return
		}
		for index := range a.Len() {
			c.compare(fmt.Sprintf("%s[%d]", path, index), a.Index(index), b.Index(index))
		}
	case reflect.Map:
		keys := func(value reflect.Value) map[string]reflect.Value {
			out := map[string]reflect.Value{}
			for _, key := range value.MapKeys() {
				name := fmt.Sprint(key)
				if key.Kind() == reflect.String {
					name = c.normalize(key.String())
				}
				out[name] = value.MapIndex(key)
			}
			return out
		}
		left, right := keys(a), keys(b)
		names := make([]string, 0, len(left))
		for name := range left {
			names = append(names, name)
		}
		sort.Strings(names)
		if len(left) != len(right) {
			c.diffs = append(c.diffs, fmt.Sprintf("%s: map size %d != %d", path, len(left), len(right)))
		}
		for _, name := range names {
			other, ok := right[name]
			if !ok {
				c.diffs = append(c.diffs, fmt.Sprintf("%s[%q]: missing", path, name))
				continue
			}
			c.compare(fmt.Sprintf("%s[%q]", path, name), left[name], other)
		}
	case reflect.String:
		c.text(path, a.String(), b.String())
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		if a.IsNil() != b.IsNil() {
			c.diffs = append(c.diffs, path+": nil-ness")
		}
	case reflect.Bool:
		if a.Bool() != b.Bool() {
			c.diffs = append(c.diffs, path+": bool")
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if a.Int() != b.Int() {
			c.diffs = append(c.diffs, fmt.Sprintf("%s: %d != %d", path, a.Int(), b.Int()))
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if a.Uint() != b.Uint() {
			c.diffs = append(c.diffs, fmt.Sprintf("%s: %d != %d", path, a.Uint(), b.Uint()))
		}
	case reflect.Float32, reflect.Float64:
		if a.Float() != b.Float() {
			c.diffs = append(c.diffs, path+": float")
		}
	default:
		c.diffs = append(c.diffs, fmt.Sprintf("%s: unsupported kind %s", path, a.Kind()))
	}
}

func (c *exemptComparison) text(path, a, b string) {
	if a == b {
		return
	}
	if c.normalize(a) != c.normalize(b) {
		left, right := c.normalize(a), c.normalize(b)
		start := 0
		for start < len(left) && start < len(right) && left[start] == right[start] {
			start++
		}
		start = max(0, start-80)
		short := func(value string) string {
			return value[min(start, len(value)):min(start+240, len(value))]
		}
		c.diffs = append(c.diffs, fmt.Sprintf("%s:\n    v6 ...%s\n    v7 ...%s", path, short(left), short(right)))
	}
}

// publishParentCopy publishes candidate into a new project store with the
// fixed test clock and review ID.
func publishParentCopy(t *testing.T, fixture liveCompositeStoreFixture, candidate publication.PreparedLiveCandidate) (ports.AnchoredRoot, *PublicationStore, ports.PublicationRun) {
	t.Helper()
	project := mustRoot(t, privateTempRoot(t))
	storePath := filepath.Join(project.String(), ".mulgae")
	if err := os.Mkdir(storePath, 0o700); err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, storePath)
	clock := publicationStoreTestClock{}
	store, err := NewPublicationStore(fixture.schema, clock, publicationStoreTestIDs{}, NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := publication.NewService(store, fixture.schema, clock, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	result, err := publisher.PublishLiveNext(t.Context(), root, candidate)
	if err != nil || result.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("publish partial parent: %v", err)
	}
	run, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		t.Fatal(err)
	}
	return root, store, run
}

// contextRefsReads is every verified read I-8 compares for one run.
type contextRefsReads struct {
	Eligibility query.VerifiedResumeParent
	Resolved    ports.PublicationRun
	Committed   query.CommittedReview
	Status      query.RunStatus
	Listing     query.RunListing
	Inspect     query.Inspection
	Findings    query.Inspection
	Finding     []query.ContentChunk
	// TargetErr is the typed refusal a live run gets from the runtime
	// target reader, which serves only captured-era source.
	TargetErr string
	Snapshot  ports.CommittedPublicationSnapshot
}

func readContextRefsRun(t *testing.T, fixture liveCompositeStoreFixture, root ports.AnchoredRoot, store *PublicationStore, run ports.PublicationRun) contextRefsReads {
	t.Helper()
	ctx := t.Context()
	var reads contextRefsReads
	if err := store.WithResumePreflightStore(ctx, root, func(view ResumePreflightStore) error {
		service, err := query.NewService(view, fixture.schema, publicationMaximumReadBytes)
		if err != nil {
			return err
		}
		reads.Eligibility, err = service.ReadResumeParentMaterial(ctx, root, run.RunID())
		return err
	}); err != nil {
		t.Fatalf("resume eligibility: %v", err)
	}
	service, err := query.NewService(store, fixture.schema, publicationMaximumReadBytes)
	if err != nil {
		t.Fatal(err)
	}
	must := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	reads.Resolved, err = service.ResolveRun(ctx, root, run.RunID())
	must("resolve", err)
	reads.Committed, err = service.ReadCommitted(ctx, run)
	must("read committed", err)
	reads.Status, err = service.ReadRunStatus(ctx, run)
	must("run status", err)
	reads.Listing, err = service.ReadRunListing(ctx, run)
	must("run listing", err)
	reads.Inspect, err = service.Inspect(ctx, run, fixture.binding, query.InspectionRequest{QueryKind: "inspect", RequirementsLimit: 10})
	must("inspect", err)
	reads.Findings, err = service.Inspect(ctx, run, fixture.binding, query.InspectionRequest{QueryKind: "findings"})
	must("findings", err)
	for _, finding := range reads.Committed.Findings() {
		chunk, err := service.ReadFinding(ctx, run, fixture.binding, finding.ID(), query.ContentContinuation{})
		must("read finding", err)
		reads.Finding = append(reads.Finding, chunk)
	}
	if _, err := service.ReadRuntimeTarget(ctx, run); err != nil {
		reads.TargetErr = err.Error()
	}
	read, err := ports.NewReadCommittedSnapshotRequest(run, publicationMaximumReadBytes)
	must("snapshot request", err)
	reads.Snapshot, err = store.ReadCommittedSnapshot(ctx, read.ForExactInspection())
	must("snapshot", err)
	return reads
}

// TestIntegrationContextRefsV7WithoutRefsEqualsV6 is the eligibility and
// verified-read part of I-8. One production-built partial parent (security
// blocked, selective recovery support, binary evidence, findings) is published
// twice under the fixed clock and review ID: once as manifest v6 through the
// legacy builder and once as manifest v7 with an empty refs list. Resume
// eligibility and every verified read are equal, unexported fields included,
// after normalizing only the exempt values, and each exempt value differs:
//   - the manifest SHA-256 wherever it is bound (item 1), including the
//     publication epoch record that binds it, whose own digest therefore
//     differs too;
//   - the publication receipt wherever it is carried, URL-encoded resource
//     URIs included (item 2);
//   - the manifest's recovery_journal.validated_candidate_sha256 (items 3
//     and 5);
//   - the manifest's own version and context_refs member.
func TestIntegrationContextRefsV7WithoutRefsEqualsV6(t *testing.T) {
	fixture := newLegacyLiveCompositeStoreFixture(t)
	v7Candidate, err := publication.WithContextRefs(fixture.parentCandidate, domain.ConstrainedContextRefs{})
	if err != nil {
		t.Fatal(err)
	}
	rootV6, storeV6, runV6 := publishParentCopy(t, fixture, fixture.parentCandidate)
	rootV7, storeV7, runV7 := publishParentCopy(t, fixture, v7Candidate)
	v6 := readContextRefsRun(t, fixture, rootV6, storeV6, runV6)
	v7 := readContextRefsRun(t, fixture, rootV7, storeV7, runV7)

	hex := func(digest string) string { return strings.TrimPrefix(digest, "sha256:") }
	manifestV6, manifestV7 := hex(v6.Snapshot.Manifest().SHA256()), hex(v7.Snapshot.Manifest().SHA256())
	receiptV6, receiptV7 := hex(v6.Inspect.PublicationReceipt), hex(v7.Inspect.PublicationReceipt)
	if manifestV6 == manifestV7 || receiptV6 == receiptV7 || len(manifestV6) != 64 || len(receiptV6) != 64 {
		t.Fatal("exempt manifest digest or publication receipt did not change with the manifest version")
	}
	epochV6, epochV7 := hex(v6.Snapshot.Epoch().Record().SHA256()), hex(v7.Snapshot.Epoch().Record().SHA256())
	candidate := func(reads contextRefsReads) string {
		t.Helper()
		var manifest struct {
			Journal struct {
				Candidate string `json:"validated_candidate_sha256"`
			} `json:"recovery_journal"`
		}
		if err := json.Unmarshal(reads.Snapshot.Manifest().Bytes(), &manifest); err != nil {
			t.Fatal(err)
		}
		return hex(manifest.Journal.Candidate)
	}
	candidateV6, candidateV7 := candidate(v6), candidate(v7)
	if epochV6 == epochV7 || candidateV6 == candidateV7 || len(candidateV6) != 64 {
		t.Fatal("exempt epoch record or validated candidate digest did not change with the manifest version")
	}
	manifestBytesV6, manifestBytesV7 := string(v6.Snapshot.Manifest().Bytes()), string(v7.Snapshot.Manifest().Bytes())
	if strings.Contains(manifestBytesV6, "context_refs") || !strings.Contains(manifestBytesV6, `"schema_version":"mulgae-run-manifest.v6"`) ||
		!strings.Contains(manifestBytesV7, `"context_refs":[],`) || !strings.Contains(manifestBytesV7, `"schema_version":"mulgae-run-manifest.v7"`) {
		t.Fatal("published manifests are not v6 without refs and v7 with an empty refs list")
	}
	if len(v6.Eligibility.Pending) != 1 || v6.Eligibility.Pending[0] != domain.RoleSecurity || len(v6.Eligibility.Accepted) != 1 ||
		len(v6.Committed.Findings()) == 0 || len(v6.Finding) == 0 || len(v6.Eligibility.Material.Support) == 0 {
		t.Fatal("the parent is not a resumable partial run with findings and support")
	}
	comparison := &exemptComparison{seen: map[[2]uintptr]bool{}, normalize: strings.NewReplacer(
		rootV6.String(), "<root>", rootV7.String(), "<root>",
		manifestV6, "<manifest-sha256>", manifestV7, "<manifest-sha256>",
		receiptV6, "<publication-receipt>", receiptV7, "<publication-receipt>",
		epochV6, "<epoch-record-sha256>", epochV7, "<epoch-record-sha256>",
		candidateV6, "<validated-candidate-sha256>", candidateV7, "<validated-candidate-sha256>",
		`"schema_version":"mulgae-run-manifest.v6"`, `"schema_version":"<run-manifest>"`,
		`"schema_version":"mulgae-run-manifest.v7"`, `"schema_version":"<run-manifest>"`,
		`"context_refs":[],`, "",
	).Replace}
	comparison.compare("reads", reflect.ValueOf(v6), reflect.ValueOf(v7))
	for _, diff := range comparison.diffs {
		t.Error(diff)
	}
}

// writeLinkedV5Status writes the runtime run status v5 a run of this release
// leaves beside its publication: linked to the run's manifest and recording
// refs and, for a resume, its parent.
func writeLinkedV5Status(t *testing.T, run ports.PublicationRun, refs domain.ConstrainedContextRefs, parent *domain.RunID) {
	t.Helper()
	session, id := run.SessionID().String(), run.RunID().String()
	runPath := writeCleanupDiagnosticFixture(t, run.Root().String(), session, id, domain.RunCompleted, cleanupP2CompletedAt, ".mulgae/"+session+"/"+id+"/manifest.json")
	path := filepath.Join(runPath, "status.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var status runtimeDiagnosticRunStatusWire
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	admission := ports.RuntimeDiagnosticAdmission{ContextRefs: refs, ParentRunID: parent, Anchors: ports.UnknownRunAnchors()}
	if err := encodeRunStatusAdmission(&status, admission); err != nil {
		t.Fatal(err)
	}
	if raw, err = json.Marshal(status); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeCleanupDiagnosticStatus(raw, run.SessionID(), run.RunID())
	if err != nil || !decoded.Admission().Equal(admission) || !bytes.Contains(raw, []byte(`"schema_version":"`+ports.RuntimeDiagnosticRunStatusSchema+`"`)) {
		t.Fatalf("linked status is not a readable v5 status with the admission: %v", err)
	}
}

// contextRefsCleanShape is what clean observes and plans for one store,
// keyed by role (the newest run and, for a composite, its parent) rather than
// by run ID, so stores with different IDs compare.
type contextRefsCleanShape struct {
	Observations     map[string]string
	ProtectedBytes   int64
	DryRunAffected   int
	Decisions        map[string]string
	RetainedSeeds    []string
	AncestorProtects []string
	OrderedActions   int
}

func cleanContextRefsStore(t *testing.T, store *PublicationStore, runs map[string]ports.PublicationRun, newest string) contextRefsCleanShape {
	t.Helper()
	ctx := t.Context()
	role := map[string]string{}
	for name, run := range runs {
		role[run.RunID().String()] = name
	}
	clock := cleanupTestClock{now: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)}
	cleanup, err := NewCleanupStore(runs[newest].Root(), store, clock)
	if err != nil {
		t.Fatal(err)
	}
	// The cleanup transaction's snapshot is the one clean plans from; it
	// verifies a composite's resume adoption inside the store transaction.
	var snapshot clean.RetentionSnapshot
	if err := cleanup.WithCleanupTransaction(ctx, func(transaction clean.CleanupTransaction) error {
		var err error
		snapshot, err = transaction.Snapshot(ctx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	shape := contextRefsCleanShape{Observations: map[string]string{}, Decisions: map[string]string{}, ProtectedBytes: snapshot.ProtectedRegularFileBytes}
	for _, run := range snapshot.Runs {
		name, ok := role[run.RunID]
		if !ok {
			t.Fatalf("clean observed an unexpected run %s", run.RunID)
		}
		shape.Observations[name] = fmt.Sprintf("kind=%s completed=%t active=%t committed=%t corrupt=%t diagnostic_protected=%t",
			run.Kind, run.Completed, run.Active, run.Committed, run.Corrupt, run.DiagnosticProtected)
	}
	cleaner, err := clean.NewService(clock, store.validator, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := cleaner.Run(ctx, clean.Request{All: true, DryRun: true})
	if err != nil || !preview.DryRun {
		t.Fatalf("dry run: %v", err)
	}
	shape.DryRunAffected = preview.AffectedRunCount
	snapshot.Now = clock.Now()
	snapshot.Policy = clean.Policy{RetentionAgeSeconds: 1, TargetBytes: 1, ExplicitKeepRunIDs: []string{runs[newest].RunID().String()}}
	snapshot.InputPolicySHA256 = cleanupTestHash("context-refs-policy")
	plan, err := clean.Plan(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, decision := range plan.RunDecisions {
		reasons := make([]string, 0, len(decision.Reasons))
		for _, reason := range decision.Reasons {
			reasons = append(reasons, fmt.Sprint(reason))
		}
		shape.Decisions[role[decision.RunID]] = decision.Decision + " " + strings.Join(reasons, ",")
	}
	for _, seed := range plan.RetentionProtection.RetainedSeedRunIDs {
		shape.RetainedSeeds = append(shape.RetainedSeeds, role[seed])
	}
	for _, ancestor := range plan.RetentionProtection.TransitiveAncestorProtection {
		shape.AncestorProtects = append(shape.AncestorProtects, role[ancestor.AncestorRunID]+"<-"+role[ancestor.RetainedDescendantRunID])
	}
	shape.OrderedActions = len(plan.OrderedActions)
	return shape
}

// TestIntegrationContextRefsCleanPlanning is the clean part of I-8: clean
// --dry-run planning and retention over ordinary v7 and composite v4 runs,
// each with a linked runtime run status v5 that records refs (and the
// parent, for the resume composite), against the same runs written in the
// previous versions (ordinary v6, composite v3). Each pair observes and plans
// identically, role for role. An ordinary run is a committed, uncorrupted
// publication whose linked v5 status is read and deleted with it (no
// protected bytes); a dry run over all runs affects it; an explicit keep
// retains it.
//
// The composite pair is compared against the legacy version rather than
// asserted healthy: cleanup's live support verifier rejects a selective
// recovery member under any support index but v5, so it classifies every
// committed live composite, v3 included, as corrupt and retains it. That
// predates context refs and is reported, not changed here.
func TestIntegrationContextRefsCleanPlanning(t *testing.T) {
	refs, err := domain.ParseContextRefs([]string{"aq:test:ref:1", "aq:test:ref:2"})
	if err != nil {
		t.Fatal(err)
	}
	ordinary := func(t *testing.T, v7 bool) contextRefsCleanShape {
		fixture := newLegacyLiveCompositeStoreFixture(t)
		candidate := fixture.parentCandidate
		if v7 {
			var err error
			if candidate, err = publication.WithContextRefs(candidate, refs); err != nil {
				t.Fatal(err)
			}
		}
		_, store, run := publishParentCopy(t, fixture, candidate)
		writeLinkedV5Status(t, run, refs, nil)
		return cleanContextRefsStore(t, store, map[string]ports.PublicationRun{"run": run}, "run")
	}
	composite := func(t *testing.T, newFixture func(*testing.T) liveCompositeStoreFixture) contextRefsCleanShape {
		fixture := newFixture(t)
		pin := fixture.preparePin(t)
		if _, err := fixture.publisher.PublishLiveCompositeObserved(t.Context(), fixture.child.Root(), fixture.candidate, nil); err != nil {
			t.Fatalf("publish composite: %v", err)
		}
		if err := pin.Settle(t.Context()); err != nil {
			t.Fatal(err)
		}
		parentID := fixture.parent.RunID()
		writeLinkedV5Status(t, fixture.parent, domain.ConstrainedContextRefs{}, nil)
		writeLinkedV5Status(t, fixture.child, refs, &parentID)
		return cleanContextRefsStore(t, fixture.store, map[string]ports.PublicationRun{"parent": fixture.parent, "child": fixture.child}, "child")
	}
	t.Run("ordinary", func(t *testing.T) {
		v6, v7 := ordinary(t, false), ordinary(t, true)
		if !reflect.DeepEqual(v6, v7) {
			t.Fatalf("v7 plans differently from v6:\nv6 %+v\nv7 %+v", v6, v7)
		}
		healthy := "kind=publication completed=true active=false committed=true corrupt=false diagnostic_protected=false"
		if v7.Observations["run"] != healthy || v7.ProtectedBytes != 0 || v7.DryRunAffected != 1 || v7.OrderedActions != 0 ||
			len(v7.RetainedSeeds) != 1 || v7.RetainedSeeds[0] != "run" {
			t.Fatalf("v7 run with a v5 status is not planned as a healthy committed run: %+v", v7)
		}
	})
	t.Run("composite", func(t *testing.T) {
		v3 := composite(t, newLegacyLiveCompositeStoreFixture)
		v4 := composite(t, func(t *testing.T) liveCompositeStoreFixture { return newLiveCompositeStoreFixtureWithRefs(t, refs) })
		if !reflect.DeepEqual(v3, v4) {
			t.Fatalf("composite v4 plans differently from v3:\nv3 %+v\nv4 %+v", v3, v4)
		}
		if len(v4.Observations) != 2 || !strings.Contains(v4.Observations["parent"], "committed=true corrupt=false") || v4.OrderedActions != 0 {
			t.Fatalf("composite store is not observed as parent and child: %+v", v4)
		}
		t.Logf("composite v3 = v4: %+v", v4)
	})
}
