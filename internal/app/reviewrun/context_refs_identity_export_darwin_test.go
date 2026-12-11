//go:build darwin && arm64

package reviewrun_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/gittarget"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/app/runstatus"
	"github.com/irootkernel/mulgae/internal/domain"
	mulgaeentry "github.com/irootkernel/mulgae/internal/entrypoint/mulgae"
	"github.com/irootkernel/mulgae/internal/ports"
)

// I-1 (identity) runs real live reviews and resumes under a fixed clock and
// fixed identities, once without refs and once with 14 explicit and 2 ambient
// refs, and compares every stored byte, every provider packet, the Haepari
// acquire payload, resume preflight, the native runs list revision and the
// exported finding origins. It lives in package reviewrun_test because the
// exporter is in the entrypoint package, which imports reviewrun.
//
// Only the §3.5 exempt values may differ, and each is asserted to differ:
//   - 1: the manifest digest, wherever a record binds it (the store epoch, a
//     composite's parent origin manifest_sha256);
//   - 2 and 7a: the parent publication receipt (resume preflight; a child's
//     live_composition.parent and origins entries);
//   - 3, 4 and 5: the validated candidate digest, which for a live composite
//     is the composite candidate digest, in the journal, the publication
//     status and the manifest recovery_journal;
//   - 7b: the resume's own receipt on export.
//
// The digest of any stored record that holds one of those values changes with
// it; compareIdentityStores accepts such a digest only when the record's bytes
// are equal once the exempt values are normalized. Stored refs appear only in
// the manifest and the runtime run status, which record them.
//
// Diagnostics other than the run status hold wall-clock provider and Haepari
// lock times, so they differ between two identical runs; they are scanned for
// refs, not compared. The request echo is covered by I-9
// (internal/composition/byte_identical_refs_test.go).

// identityRefs is the admitted list of a review with 14 explicit and 2
// ambient refs, merged as the entry seam merges them.
func identityRefs(t *testing.T, prefix string) domain.ConstrainedContextRefs {
	t.Helper()
	values := make([]string, 14)
	for index := range values {
		values[index] = fmt.Sprintf("aq:test:%s:%02d", prefix, index+1)
	}
	explicit, err := domain.ParseContextRefs(values)
	if err != nil {
		t.Fatal(err)
	}
	ambient := fmt.Sprintf(`{"v":1,"refs":["aq:aquarium:task:%s-ambient-1","aq:aquarium:task:%s-ambient-2"]}`, prefix, prefix)
	refs, fault := domain.MergeAmbientContext(explicit, ambient, true)
	if fault != nil || refs.Len() != 16 {
		t.Fatalf("ambient merge: %v, %d refs", fault, refs.Len())
	}
	return refs
}

// identityExempt is one exempt value pair: the two runs' values must differ.
type identityExempt struct {
	label string
	x, y  string
}

// compareIdentityStores compares two artifact stores. Every file outside
// diagnostics, and the runtime run status, must be equal once the refs
// members, the exempt values and the digests of records that hold them are
// normalized. It returns the names of the files whose raw bytes differ.
func compareIdentityStores(t *testing.T, x, y reviewrun.ContextRefsIdentityRun, refsX, refsY domain.ConstrainedContextRefs, exempt []identityExempt) []string {
	t.Helper()
	if !slices.Equal(slices.Sorted(maps.Keys(x.Files)), slices.Sorted(maps.Keys(y.Files))) {
		t.Fatalf("stored file sets differ:\n%v\n%v", slices.Sorted(maps.Keys(x.Files)), slices.Sorted(maps.Keys(y.Files)))
	}
	compared := func(name string) bool {
		return !strings.HasPrefix(name, "diagnostics/") || strings.Count(name, "/") == 3 && strings.HasSuffix(name, "/status.json")
	}
	replacements := map[string]string{}
	for _, value := range exempt {
		if value.x == "" || value.x == value.y {
			t.Fatalf("exempt value %s does not differ: %q", value.label, value.x)
		}
		replacements[value.x], replacements[value.y] = "<"+value.label+">", "<"+value.label+">"
	}
	// A store holds the given refs in the manifest and run status of the run
	// that recorded them, and an empty list in every other v7 manifest.
	normalize := func(raw []byte, refs domain.ConstrainedContextRefs) string {
		text := strings.ReplaceAll(string(raw), `"context_refs":[]`, `"context_refs":<refs>`)
		if refs.Len() > 0 {
			list, _ := json.Marshal(refs.RawValues())
			text = strings.ReplaceAll(text, `"context_refs":`+string(list), `"context_refs":<refs>`)
		}
		keys := slices.Collect(maps.Keys(replacements))
		sort.Slice(keys, func(i, j int) bool {
			return len(keys[i]) > len(keys[j]) || len(keys[i]) == len(keys[j]) && keys[i] < keys[j]
		})
		for _, key := range keys {
			text = strings.ReplaceAll(text, key, replacements[key])
		}
		return text
	}
	digest := func(raw []byte) string {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	differing := []string{}
	for _, name := range slices.Sorted(maps.Keys(x.Files)) {
		if compared(name) && !bytes.Equal(x.Files[name], y.Files[name]) {
			differing = append(differing, name)
		}
	}
	// A record whose normalized bytes are equal may still differ in its own
	// digest, which another record binds; repeat until no digest is added.
	for changed := true; changed; {
		changed = false
		for _, name := range differing {
			a, b := digest(x.Files[name]), digest(y.Files[name])
			if _, known := replacements[a]; known || normalize(x.Files[name], refsX) != normalize(y.Files[name], refsY) {
				continue
			}
			replacements[a], replacements[b] = "<sha256 of "+name+">", "<sha256 of "+name+">"
			changed = true
		}
	}
	for _, name := range differing {
		if a, b := normalize(x.Files[name], refsX), normalize(y.Files[name], refsY); a != b {
			t.Errorf("%s differs beyond the exempt values:\n%s\n----\n%s", name, a, b)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	return differing
}

// assertRefsContained fails when a stored file other than a manifest or the
// runtime run status holds a ref of refs.
func assertRefsContained(t *testing.T, run reviewrun.ContextRefsIdentityRun, refs domain.ConstrainedContextRefs) {
	t.Helper()
	for name, raw := range run.Files {
		home := strings.HasSuffix(name, "/manifest.json") && !strings.HasPrefix(name, "diagnostics/") ||
			strings.HasPrefix(name, "diagnostics/") && strings.Count(name, "/") == 3 && strings.HasSuffix(name, "/status.json")
		for _, ref := range refs.RawValues() {
			if !home && bytes.Contains(raw, []byte(ref)) {
				t.Fatalf("%s holds ref %s", name, ref)
			}
		}
	}
}

func identityRunFile(t *testing.T, run reviewrun.ContextRefsIdentityRun, suffix string) []byte {
	t.Helper()
	prefix := run.SessionID.String() + "/" + run.RunID.String() + "/"
	raw, ok := run.Files[prefix+suffix]
	if !ok {
		t.Fatalf("run %s has no %s", run.RunID, suffix)
	}
	return raw
}

func identityJSONField(t *testing.T, raw []byte, path ...string) string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	for _, key := range path {
		object, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("no %v in %s", path, raw)
		}
		value = object[key]
	}
	text, ok := value.(string)
	if !ok || text == "" {
		t.Fatalf("no string %v in %s", path, raw)
	}
	return text
}

func identityDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// assertIdentityExecution compares the provider packets and the Haepari
// acquire payloads, which hold neither refs nor a parent.
func assertIdentityExecution(t *testing.T, x, y reviewrun.ContextRefsIdentityRun, packets int, refs domain.ConstrainedContextRefs, parent string) {
	t.Helper()
	if len(x.Packets) != packets || !slices.Equal(x.Packets, y.Packets) {
		t.Fatalf("provider packets differ or are missing: %d / %d", len(x.Packets), len(y.Packets))
	}
	if len(x.LockPayloads) != 1 || len(y.LockPayloads) != 1 || !bytes.Equal(x.LockPayloads[0], y.LockPayloads[0]) {
		t.Fatalf("Haepari acquire payloads differ: %q / %q", x.LockPayloads, y.LockPayloads)
	}
	var payload struct {
		RequestKey string `json:"request_key"`
	}
	if err := json.Unmarshal(y.LockPayloads[0], &payload); err != nil || payload.RequestKey != "mulgae-"+y.RunID.String() {
		t.Fatalf("Haepari request key is not the run's own: %s (%v)", y.LockPayloads[0], err)
	}
	for _, packet := range append(slices.Clone(y.Packets), string(y.LockPayloads[0])) {
		for _, ref := range refs.RawValues() {
			if strings.Contains(packet, ref) {
				t.Fatalf("a packet or the lock payload holds ref %s", ref)
			}
		}
		if parent != "" && strings.Contains(packet, parent) {
			t.Fatal("a resume packet or lock payload holds the parent run")
		}
	}
}

// assertPreflightEqualExceptReceipt compares two resume preflight results;
// the parent receipt is exempt (items 2 and 7a) when the parents' refs differ.
func assertPreflightEqualExceptReceipt(t *testing.T, x, y reviewrun.ResumePreflightResult, receiptsDiffer bool) {
	t.Helper()
	if (x.ParentReceipt != y.ParentReceipt) != receiptsDiffer || !x.ParentReceipt.Valid() {
		t.Fatalf("parent receipts: %s / %s, want differ=%v", x.ParentReceipt, y.ParentReceipt, receiptsDiffer)
	}
	x.ParentReceipt, y.ParentReceipt = domain.PublicationReceipt{}, domain.PublicationReceipt{}
	if !reflect.DeepEqual(x, y) {
		t.Fatalf("resume preflight eligibility differs:\n%+v\n%+v", x, y)
	}
	if !slices.Equal(x.Accepted, []domain.Role{domain.RoleLogic}) || !slices.Equal(x.Pending, []domain.Role{domain.RoleSecurity}) || !x.ProjectBinding.Valid() {
		t.Fatalf("parent is not the partial logic/security fixture: %+v", x)
	}
}

type identityRequestIDs struct{}

func (identityRequestIDs) NewRequestID(time.Time) (string, error) {
	return "i_019f5a09-5eef-7001-8001-000000000001", nil
}

type identityClock struct{}

func (identityClock) Now() time.Time { return time.Date(2026, 7, 19, 12, 0, 0, 0, time.UTC) }

func identityQueries(t *testing.T, harness *reviewrun.ContextRefsIdentityHarness) (*filesystem.PublicationStore, *query.Service) {
	t.Helper()
	store, err := filesystem.NewPublicationStore(harness.Schema(), identityClock{}, adapterruntime.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	queries, err := query.NewService(store, harness.Schema(), ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return store, queries
}

// identityRunsRevision is the native runs list revision, computed from the
// same inputs as the runs command (entrypoint/mulgae/runs_list.go).
func identityRunsRevision(t *testing.T, harness *reviewrun.ContextRefsIdentityHarness) (string, []byte) {
	t.Helper()
	store, queries := identityQueries(t, harness)
	contexts, err := query.NewProjectContextService(gittarget.ProjectBindingObserver{})
	if err != nil {
		t.Fatal(err)
	}
	lister, err := runstatus.NewLister(contexts, filesystem.NewRunListing(), store, runstatus.NewPublicationListingQueries(queries), filesystem.NewDiagnosticStatusReader())
	if err != nil {
		t.Fatal(err)
	}
	page, err := lister.List(t.Context(), runstatus.ListRequest{ProjectRoot: harness.ProjectRoot(), ArtifactRoot: harness.ArtifactRoot(), Limit: 20})
	if err != nil || len(page.Runs) != 1 {
		t.Fatalf("runs list: %d rows, %v", len(page.Runs), err)
	}
	data := struct {
		ProjectRef     *string             `json:"project_ref"`
		ProjectBinding *string             `json:"project_binding"`
		Runs           []runstatus.ListRow `json:"runs"`
		OmittedCount   int                 `json:"omitted_count"`
		NextCursor     *string             `json:"next_cursor"`
		Reasons        []struct{}          `json:"reasons"`
	}{page.ProjectRef, page.ProjectBinding, page.Runs, page.OmittedCount, page.NextCursor, []struct{}{}}
	revision, err := query.ObservationRevision(query.RunsListRevisionSchema, struct {
		Limit  int     `json:"limit"`
		Cursor *string `json:"cursor"`
	}{20, nil}, data)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return revision, rows
}

// TestIntegrationContextRefsIdentityOrdinary is the ordinary part of I-1.
func TestIntegrationContextRefsIdentityOrdinary(t *testing.T) {
	harness := reviewrun.NewContextRefsIdentityHarness(t)
	none, refs := domain.ConstrainedContextRefs{}, identityRefs(t, "ordinary")
	run := func(refs domain.ConstrainedContextRefs) (reviewrun.ContextRefsIdentityRun, reviewrun.ResumePreflightResult, string, []byte) {
		harness.Reset()
		result := harness.Ordinary(refs)
		revision, rows := identityRunsRevision(t, harness)
		return result, harness.Preflight(result.RunID), revision, rows
	}
	without, preflightWithout, revisionWithout, rowsWithout := run(none)
	repeat, preflightRepeat, revisionRepeat, _ := run(none)
	with, preflightWith, revisionWith, rowsWith := run(refs)

	// Determinism: two identical runs store equal bytes, so the comparison
	// with refs below has nothing to hide behind.
	if differing := compareIdentityStores(t, without, repeat, none, none, nil); len(differing) != 0 {
		t.Fatalf("two identical runs differ: %v", differing)
	}
	assertIdentityExecution(t, without, repeat, 2, refs, "")
	assertPreflightEqualExceptReceipt(t, preflightWithout, preflightRepeat, false)
	if revisionWithout != revisionRepeat {
		t.Fatal("two identical runs list different revisions")
	}

	manifestWithout, manifestWith := identityRunFile(t, without, "manifest.json"), identityRunFile(t, with, "manifest.json")
	validated := func(manifest []byte) string {
		return identityJSONField(t, manifest, "recovery_journal", "validated_candidate_sha256")
	}
	differing := compareIdentityStores(t, without, with, none, refs, []identityExempt{
		{"validated candidate digest (items 3, 5)", validated(manifestWithout), validated(manifestWith)},
		{"manifest digest (item 1)", identityDigest(manifestWithout), identityDigest(manifestWith)},
	})
	prefix := without.SessionID.String() + "/" + without.RunID.String() + "/"
	want := []string{"diagnostics/" + prefix + "status.json", prefix + "manifest.json", prefix + "publication/journal.json", prefix + "status.json", "store/epochs/epoch_00000000000000000001.json"}
	if !slices.Equal(differing, want) {
		t.Fatalf("files that differ with refs: %v, want %v", differing, want)
	}
	assertRefsContained(t, with, refs)
	assertIdentityExecution(t, without, with, 2, refs, "")
	for _, member := range []string{"source/source.json", "support/selective-recovery.json"} {
		if !bytes.Equal(identityRunFile(t, without, member), identityRunFile(t, with, member)) {
			t.Fatalf("%s differs with refs", member)
		}
	}
	if identityJSONField(t, manifestWithout, "target", "source_identity_sha256") != identityJSONField(t, manifestWith, "target", "source_identity_sha256") {
		t.Fatal("source identity differs with refs")
	}
	// Resume preflight: the same eligibility; the receipt binds the manifest.
	assertPreflightEqualExceptReceipt(t, preflightWithout, preflightWith, true)
	if revisionWithout != revisionWith || !bytes.Equal(rowsWithout, rowsWith) {
		t.Fatalf("native runs list revision differs with refs:\n%s\n%s", rowsWithout, rowsWith)
	}
}

// TestIntegrationContextRefsNoChangeRecordsRefs drives a no-change review
// through the live service. It records the refs in run manifest v7 as a
// changed review does, with no provider call and no Haepari hold, and an
// empty list still writes v7.
func TestIntegrationContextRefsNoChangeRecordsRefs(t *testing.T) {
	harness := reviewrun.NewContextRefsIdentityHarness(t)
	for _, refs := range []domain.ConstrainedContextRefs{identityRefs(t, "nochange"), {}} {
		harness.Reset()
		run := harness.NoChange(refs)
		var manifest struct {
			SchemaVersion string            `json:"schema_version"`
			Attempts      []json.RawMessage `json:"attempts"`
			ContextRefs   []string          `json:"context_refs"`
		}
		var final struct {
			Target struct {
				LiveSource struct {
					NoChange bool `json:"no_change"`
				} `json:"live_source"`
			} `json:"target"`
		}
		prefix := run.SessionID.String() + "/" + run.RunID.String() + "/"
		reviews := 0
		for name, raw := range run.Files {
			if strings.HasPrefix(name, prefix+"review_") && !strings.Contains(strings.TrimPrefix(name, prefix), "/") {
				reviews++
				if err := json.Unmarshal(raw, &final); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := json.Unmarshal(identityRunFile(t, run, "manifest.json"), &manifest); err != nil || reviews != 1 {
			t.Fatalf("manifest %v, %d final reviews", err, reviews)
		}
		if manifest.SchemaVersion != "mulgae-run-manifest.v7" || !slices.Equal(manifest.ContextRefs, refs.RawValues()) {
			t.Fatalf("no-change manifest %s records refs %q, want v7 with %q", manifest.SchemaVersion, manifest.ContextRefs, refs.RawValues())
		}
		if !final.Target.LiveSource.NoChange || len(manifest.Attempts) != 0 || len(run.Packets) != 0 || len(run.LockPayloads) != 0 {
			t.Fatalf("not a no-change run: no_change %t, %d attempts, %d packets, %d lock payloads", final.Target.LiveSource.NoChange, len(manifest.Attempts), len(run.Packets), len(run.LockPayloads))
		}
		assertRefsContained(t, run, refs)
	}
}

// identityExport exports run through the redacted export service and returns
// findings.json's rows.
func identityExport(t *testing.T, harness *reviewrun.ContextRefsIdentityHarness, run domain.RunID, name string) []identityExportedFinding {
	t.Helper()
	_, queries := identityQueries(t, harness)
	installer, err := filesystem.NewExportInstaller(filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	exports, err := mulgaeentry.NewRedactedExportService(queries, installer, identityClock{}, identityRequestIDs{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := exports.ExportRedactedRun(t.Context(), mulgaeentry.RedactedExportRequest{ProjectRoot: harness.ProjectRoot(), ArtifactRoot: harness.ArtifactRoot(),
		RunID: run.String(), OutputPath: "exports/" + name + ".zip", Redacted: true})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	reader, err := zip.OpenReader(filepath.Join(harness.ProjectRoot().String(), result.BundleURI))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for _, file := range reader.File {
		if file.Name != "findings.json" {
			continue
		}
		body, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(body)
		body.Close()
		if err != nil {
			t.Fatal(err)
		}
		var findings []identityExportedFinding
		if err := json.Unmarshal(raw, &findings); err != nil {
			t.Fatal(err)
		}
		return findings
	}
	t.Fatal("export has no findings.json")
	return nil
}

type identityExportedFinding struct {
	ID     string `json:"id"`
	Role   string `json:"role"`
	Origin *struct {
		SessionID          string `json:"session_id"`
		RunID              string `json:"run_id"`
		ReviewID           string `json:"review_id"`
		FindingID          string `json:"finding_id"`
		SourceSHA256       string `json:"source_identity_sha256"`
		PublicationReceipt string `json:"publication_receipt"`
	} `json:"origin"`
}

// assertSingleRunProvenance is the §3.4 check: each exported origin equals
// the committed composite's origin entry for that finding, with a null
// receipt replaced by the composite's own receipt. It returns that receipt.
func assertSingleRunProvenance(t *testing.T, harness *reviewrun.ContextRefsIdentityHarness, child reviewrun.ContextRefsIdentityRun, parent domain.RunID, findings []identityExportedFinding) string {
	t.Helper()
	_, queries := identityQueries(t, harness)
	run, err := queries.ResolveRun(t.Context(), harness.ArtifactRoot(), child.RunID)
	if err != nil {
		t.Fatal(err)
	}
	committed, err := queries.ReadCommitted(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := queries.LiveCompositeReceipt(t.Context(), run, committed.FinalSHA256())
	if err != nil {
		t.Fatal(err)
	}
	origins := committed.LiveFindingOrigins()
	if len(findings) != 2 || len(origins) != 2 {
		t.Fatalf("want one parent and one resumed finding: %d exported, %d origins", len(findings), len(origins))
	}
	for _, finding := range findings {
		origin, ok := origins[finding.ID]
		if !ok || finding.Origin == nil || len(origin.FindingBindings) != 1 {
			t.Fatalf("finding %s has no single origin", finding.ID)
		}
		want := receipt.String()
		if origin.PublicationReceipt != nil {
			want = *origin.PublicationReceipt
		}
		got := *finding.Origin
		if got.SessionID != origin.SessionID || got.RunID != origin.RunID || got.ReviewID != origin.ReviewID ||
			got.FindingID != origin.FindingBindings[0].OriginFindingID || got.SourceSHA256 != origin.SourceIdentitySHA256 || got.PublicationReceipt != want {
			t.Fatalf("exported origin of %s differs from the committed composite: %+v / %+v", finding.ID, got, origin)
		}
		carried := finding.Role == string(domain.RoleLogic)
		if carried != (got.RunID == parent.String()) || carried == (got.PublicationReceipt == receipt.String()) {
			t.Fatalf("finding %s (%s) has the wrong run or receipt: %+v", finding.ID, finding.Role, got)
		}
	}
	return receipt.String()
}

// TestIntegrationContextRefsIdentityResume is the resume part of I-1: the same
// verified parent resumed without and with the resume's own refs, and a
// parent with refs resumed without, under fixed identities.
func TestIntegrationContextRefsIdentityResume(t *testing.T) {
	harness := reviewrun.NewContextRefsIdentityHarness(t)
	none := domain.ConstrainedContextRefs{}
	parentRefs, resumeRefs := identityRefs(t, "parent"), identityRefs(t, "resume")
	type variant struct {
		parent, child reviewrun.ContextRefsIdentityRun
		preflight     reviewrun.ResumePreflightResult
		findings      []identityExportedFinding
		receipt       string
	}
	resume := func(name string, parentRefs, childRefs domain.ConstrainedContextRefs) variant {
		harness.Reset()
		var result variant
		result.parent = harness.Ordinary(parentRefs)
		result.preflight = harness.Preflight(result.parent.RunID)
		result.child = harness.Resume(result.parent.RunID, childRefs)
		result.findings = identityExport(t, harness, result.child.RunID, name)
		result.receipt = assertSingleRunProvenance(t, harness, result.child, result.parent.RunID, result.findings)
		return result
	}
	plain := resume("plain", none, none)
	own := resume("own-refs", none, resumeRefs)
	inherited := resume("parent-refs", parentRefs, none)
	child := plain.child.SessionID.String() + "/" + plain.child.RunID.String() + "/"
	parent := plain.parent.SessionID.String() + "/" + plain.parent.RunID.String() + "/"
	validated := func(run reviewrun.ContextRefsIdentityRun) string {
		return identityJSONField(t, identityRunFile(t, run, "manifest.json"), "recovery_journal", "validated_candidate_sha256")
	}

	// The resume's own refs: the same parent, packets, lock payload,
	// selective-recovery v2 document and composite review; only the
	// composite manifest's refs, its candidate digest and the digests that
	// bind the manifest differ.
	assertPreflightEqualExceptReceipt(t, plain.preflight, own.preflight, false)
	differing := compareIdentityStores(t, plain.child, own.child, none, resumeRefs, []identityExempt{
		{"composite candidate digest (items 3, 4, 5)", validated(plain.child), validated(own.child)},
		{"composite manifest digest (item 1)", identityDigest(identityRunFile(t, plain.child, "manifest.json")), identityDigest(identityRunFile(t, own.child, "manifest.json"))},
	})
	want := []string{"diagnostics/" + child + "status.json", child + "manifest.json", child + "publication/journal.json", child + "status.json", "store/epochs/epoch_00000000000000000002.json"}
	if !slices.Equal(differing, want) {
		t.Fatalf("files that differ with the resume's refs: %v, want %v", differing, want)
	}
	assertRefsContained(t, own.child, resumeRefs)
	assertIdentityExecution(t, plain.child, own.child, 1, resumeRefs, plain.parent.RunID.String())
	for _, member := range []string{"support/selective-recovery.json", "support/index.json"} {
		if !bytes.Equal(identityRunFile(t, plain.child, member), identityRunFile(t, own.child, member)) {
			t.Fatalf("%s differs with the resume's refs", member)
		}
	}
	// Export: parent-carried origins are equal in every member; the resumed
	// role's origins are equal except the resume's own receipt (item 7b).
	if plain.receipt == own.receipt {
		t.Fatal("the resume's own receipt does not bind its refs")
	}
	for index, finding := range plain.findings {
		other := own.findings[index]
		if finding.Role == string(domain.RoleSecurity) {
			if finding.Origin.PublicationReceipt != plain.receipt || other.Origin.PublicationReceipt != own.receipt {
				t.Fatal("resumed origins do not carry the resume's own receipt")
			}
			other.Origin.PublicationReceipt = finding.Origin.PublicationReceipt
		}
		if !reflect.DeepEqual(finding, other) {
			t.Fatalf("exported finding %s differs beyond item 7b: %+v / %+v", finding.ID, finding.Origin, other.Origin)
		}
	}

	// A parent with refs: the same eligibility, packets and lock payload; the
	// parent receipt (7a) and the parent manifest digest (item 1) carried
	// into the composite differ, with the digests of the records that hold
	// them.
	assertPreflightEqualExceptReceipt(t, plain.preflight, inherited.preflight, true)
	differing = compareIdentityStores(t, plain.child, inherited.child, none, parentRefs, []identityExempt{
		{"parent validated candidate digest (items 3, 5)", validated(plain.parent), validated(inherited.parent)},
		{"parent manifest digest (item 1)", identityDigest(identityRunFile(t, plain.parent, "manifest.json")), identityDigest(identityRunFile(t, inherited.parent, "manifest.json"))},
		{"parent receipt (items 2, 7a)", plain.preflight.ParentReceipt.String(), inherited.preflight.ParentReceipt.String()},
		{"composite candidate digest (items 3, 4, 5)", validated(plain.child), validated(inherited.child)},
	})
	want = []string{"diagnostics/" + parent + "status.json", parent + "manifest.json", parent + "publication/journal.json", parent + "status.json",
		child + "manifest.json", child + "publication/journal.json", child + "review_019f5a09-5ee1-7001-8001-000000000001.json", child + "status.json",
		child + "support/index.json", child + "support/origins/logic.json", child + "support/selective-recovery.json", child + "validation/final-candidate.json",
		"store/epochs/epoch_00000000000000000001.json", "store/epochs/epoch_00000000000000000002.json"}
	if !slices.Equal(differing, want) {
		t.Fatalf("files that differ with the parent's refs: %v, want %v", differing, want)
	}
	assertRefsContained(t, inherited.child, parentRefs)
	assertIdentityExecution(t, plain.child, inherited.child, 1, parentRefs, plain.parent.RunID.String())
	for index, finding := range plain.findings {
		other := inherited.findings[index]
		if finding.Role == string(domain.RoleLogic) {
			if finding.Origin.PublicationReceipt != plain.preflight.ParentReceipt.String() || other.Origin.PublicationReceipt != inherited.preflight.ParentReceipt.String() {
				t.Fatal("parent-carried origins do not carry the parent receipt")
			}
			other.Origin.PublicationReceipt = finding.Origin.PublicationReceipt
		} else {
			if finding.Origin.PublicationReceipt != plain.receipt || other.Origin.PublicationReceipt != inherited.receipt {
				t.Fatal("resumed origins do not carry the resume's own receipt")
			}
			other.Origin.PublicationReceipt = finding.Origin.PublicationReceipt
		}
		if !reflect.DeepEqual(finding, other) {
			t.Fatalf("exported finding %s differs beyond items 7a and 7b: %+v / %+v", finding.ID, finding.Origin, other.Origin)
		}
	}
}
