//go:build darwin && arm64

package cockpit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/haepari"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

func TestIntegrationHaepariLockAttribution(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	native := binaryfixture.IntegrationNativeHome(t, binary)

	project := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "project")
	binaryfixture.InitializeReviewGitRepository(t, project)
	binaryfixture.CommitReviewTarget(t, project)

	// Create a symlink alias pointing to the Git project root to verify
	// F_GETPATH / symlink-resolved project_ref parity with `mulgae runs list`.
	symlinkDir := binaryfixture.CanonicalTestTempDir(t)
	projectAlias := filepath.Join(symlinkDir, "project-symlink")
	if err := os.Symlink(project, projectAlias); err != nil {
		t.Fatal(err)
	}

	providers := binaryfixture.CanonicalTestTempDir(t)
	bundle, node, launcher := binaryfixture.FakeZCodeAppPaths(providers)
	providerLog := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "provider.jsonl")
	binaryfixture.BuildFakeZCodeWithReport(t, source, node, launcher, providerLog, "success", "", binaryfixture.ContextRefsReport)

	withAttr := haeparifixture.New(t)
	withAttr.SetAttributionV1(true)
	withoutAttr := haeparifixture.New(t)
	withoutAttr.SetAttributionV1(false)

	envAttr := binaryfixture.IsolatedMulgaeEnvWithController(t, native, providers, withAttr.Home)
	envNoAttr := binaryfixture.IsolatedMulgaeEnvWithController(t, native, providers, withoutAttr.Home)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, envAttr, "zcode", "logic,security", bundle)

	readRunsListProjectRef := func(dir string) *string {
		t.Helper()
		res := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, dir, binaryfixture.RunsPathOnly, "runs", "list", "--output", "json")
		if res.ExitCode != 0 {
			t.Fatalf("runs list %s: exit=%d stderr=%s", dir, res.ExitCode, res.Stderr)
		}
		var env struct {
			Result struct {
				ProjectRef *string `json:"project_ref"`
			} `json:"result"`
		}
		if err := json.Unmarshal(res.Stdout, &env); err != nil {
			t.Fatalf("decode runs list: %v (%s)", err, res.Stdout)
		}
		return env.Result.ProjectRef
	}

	readIntent := func(root, sessionID, runID string) artifactwire.HaepariLockIntentWireV4 {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, ".mulgae", artifactwire.DiagnosticHaepariLockIntentPath(sessionID, runID)))
		if err != nil {
			t.Fatalf("read intent: %v", err)
		}
		var intent artifactwire.HaepariLockIntentWireV4
		if err := json.Unmarshal(raw, &intent); err != nil {
			t.Fatalf("decode intent: %v (%s)", err, raw)
		}
		return intent
	}

	parseReviewEnvelope := func(res binaryfixture.BinaryResult) (sessionID, runID, sourceIdentity string) {
		t.Helper()
		var env struct {
			Result struct {
				SessionID      string `json:"session_id"`
				RunID          string `json:"run_id"`
				SourceIdentity string `json:"source_identity_sha256"`
			} `json:"result"`
		}
		if err := json.Unmarshal(res.Stdout, &env); err != nil {
			t.Fatalf("decode review envelope: %v (%s)", err, res.Stdout)
		}
		return env.Result.SessionID, env.Result.RunID, env.Result.SourceIdentity
	}

	runsListProjectRef := readRunsListProjectRef(project)
	if runsListProjectRef == nil || !strings.HasPrefix(*runsListProjectRef, "aq:git:repo:") {
		t.Fatalf("runs list project_ref = %v, want aq:git:repo:...", runsListProjectRef)
	}
	aliasProjectRef := readRunsListProjectRef(projectAlias)
	if aliasProjectRef == nil || *aliasProjectRef != *runsListProjectRef {
		t.Fatalf("symlink runs list project_ref = %v, want %s", aliasProjectRef, *runsListProjectRef)
	}

	// 1. Compare identical review WITH vs WITHOUT attribution/v1:
	//    - with attribution/v1: sends context_refs=[project_ref, aq:mulgae:run:<run-id>], v4 send_attribution=true
	//    - without attribution/v1: sends byte-identical 4-field body, v4 send_attribution=false
	//    - request_key, holder, payload_sha256, source_identity, and provider prompts are equal (same session/run shapes)
	resNoAttr := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, envNoAttr, "review", "--head", "--roles", "logic", "--output", "json")
	if resNoAttr.ExitCode != 0 || len(resNoAttr.Stderr) != 0 {
		t.Fatalf("review without attribution/v1: exit=%d stderr=%q stdout=%s", resNoAttr.ExitCode, resNoAttr.Stderr, resNoAttr.Stdout)
	}
	obsAfterNoAttr := binaryfixture.FakeZCodeReviewObservations(t, providerLog)
	if len(obsAfterNoAttr) != 1 {
		t.Fatalf("expected 1 provider observation without attr, got %d", len(obsAfterNoAttr))
	}
	sessNoAttr, runNoAttr, srcNoAttr := parseReviewEnvelope(resNoAttr)
	intentNoAttr := readIntent(project, sessNoAttr, runNoAttr)
	if intentNoAttr.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 ||
		intentNoAttr.SendAttribution ||
		len(intentNoAttr.ContextRefs) != 0 {
		t.Fatalf("unattributed v4 intent mismatch: %+v", intentNoAttr)
	}
	noAttrBodies := withoutAttr.RawAcquireBodies()
	if len(noAttrBodies) != 1 || string(noAttrBodies[0]) != intentNoAttr.PayloadJSON || bytes.Contains(noAttrBodies[0], []byte("context_refs")) {
		t.Fatalf("without attribution/v1 must send byte-identical 4-field body: got %s vs %s", noAttrBodies, intentNoAttr.PayloadJSON)
	}

	// Run through the symlinked project root with attribution/v1 and 0 caller refs.
	resWithAttr := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, projectAlias, envAttr, "review", "--head", "--roles", "logic", "--output", "json")
	if resWithAttr.ExitCode != 0 || len(resWithAttr.Stderr) != 0 {
		t.Fatalf("review with attribution/v1 (0 refs, symlink): exit=%d stderr=%q stdout=%s", resWithAttr.ExitCode, resWithAttr.Stderr, resWithAttr.Stdout)
	}
	obsAfterWithAttr := binaryfixture.FakeZCodeReviewObservations(t, providerLog)
	if len(obsAfterWithAttr) != 2 {
		t.Fatalf("expected 2 provider observations total, got %d", len(obsAfterWithAttr))
	}
	sessWithAttr, runWithAttr, srcWithAttr := parseReviewEnvelope(resWithAttr)
	intentWithAttr := readIntent(project, sessWithAttr, runWithAttr)
	wantZeroRefs := []string{*runsListProjectRef, "aq:mulgae:run:" + runWithAttr}
	if intentWithAttr.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 ||
		!intentWithAttr.SendAttribution ||
		!slices.Equal(intentWithAttr.ContextRefs, wantZeroRefs) {
		t.Fatalf("attributed v4 intent (0 refs) mismatch: %+v want %v", intentWithAttr, wantZeroRefs)
	}
	if got := withAttr.RequestContextRefs("mulgae-" + runWithAttr); !slices.Equal(got, wantZeroRefs) {
		t.Fatalf("haepari wire context_refs (0 refs, symlink) = %v, want %v", got, wantZeroRefs)
	}
	// Verify request_key/holder/payload_sha256 invariant & source identity + prompt equality!
	sumAttr := sha256.Sum256([]byte(intentWithAttr.PayloadJSON))
	if intentWithAttr.Payload.RequestKey != "mulgae-"+runWithAttr ||
		intentWithAttr.Payload.Holder != "mulgae:"+sessWithAttr+":"+runWithAttr ||
		intentWithAttr.PayloadSHA256 != "sha256:"+hex.EncodeToString(sumAttr[:]) {
		t.Fatalf("attributed payload digest/identity drifted: %+v", intentWithAttr)
	}
	if !ports.ValidMulgaeSHA256Digest(srcNoAttr) || !ports.ValidMulgaeSHA256Digest(srcWithAttr) {
		t.Fatalf("expected non-empty sha256 source_identity_sha256, got noAttr=%q withAttr=%q", srcNoAttr, srcWithAttr)
	}
	if srcNoAttr != srcWithAttr {
		t.Fatalf("source identity differed with vs without attribution: %q vs %q", srcNoAttr, srcWithAttr)
	}
	normalizePrompt := func(prompt string) string {
		s := binaryfixture.MaskContextRefsOutput([]byte(prompt))
		s = regexp.MustCompile(`section-id:[0-9a-f]{32}`).ReplaceAllString(s, "section-id:<nonce>")
		s = regexp.MustCompile(`Mulgae-END/[0-9a-f]{32}`).ReplaceAllString(s, "Mulgae-END/<nonce>")
		s = regexp.MustCompile(`MULGAE_COMPLETE:[0-9a-f]{32}`).ReplaceAllString(s, "MULGAE_COMPLETE:<nonce>")
		s = regexp.MustCompile(`/[^\s]+/role-report\.md`).ReplaceAllString(s, "<scratch-output>/role-report.md")
		return s
	}
	if p1, p2 := normalizePrompt(obsAfterNoAttr[0].Prompt), normalizePrompt(obsAfterWithAttr[1].Prompt); p1 != p2 {
		t.Fatalf("provider prompts differed with vs without attribution:\n--- no attr ---\n%s\n--- with attr ---\n%s", p1, p2)
	}

	// 2. Run with 14 explicit refs -> fills all 16 slots, 0 dropped, 0 stderr.
	fourteen := binaryfixture.ContextRefsSequence("exp14", 14)
	res14 := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, envAttr, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, binaryfixture.ContextRefsFlags(fourteen)...)...)
	if res14.ExitCode != 0 || len(res14.Stderr) != 0 {
		t.Fatalf("14 explicit refs: exit=%d stderr=%q stdout=%s", res14.ExitCode, res14.Stderr, res14.Stdout)
	}
	_, run14, _ := parseReviewEnvelope(res14)
	want16 := append([]string{*runsListProjectRef, "aq:mulgae:run:" + run14}, fourteen...)
	if got := withAttr.RequestContextRefs("mulgae-" + run14); !slices.Equal(got, want16) {
		t.Fatalf("14 explicit refs wire = %v, want %v", got, want16)
	}
	binaryfixture.ScanSentinels(t, "14-explicit", res14.Stdout, res14.Stderr)

	// 3. Run with 16 stored refs (14 explicit + 2 ambient) -> truncates to 16,
	//    exact count-only stderr warning line, full stored manifest & status unchanged,
	//    stdout byte-identical (masked), zero sentinel leakage!
	ambientOverflow := []any{"aq:" + binaryfixture.ContextRefsSentinel + ":amb:15", "aq:" + binaryfixture.ContextRefsSentinel + ":amb:16"}
	env16 := withAmbient(envAttr, binaryfixture.AmbientDocument(ambientOverflow))
	res16 := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, env16, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, binaryfixture.ContextRefsFlags(fourteen)...)...)
	wantWarn := "mulgae: warning: haepari lock attribution truncated; dropped 2\n"
	if res16.ExitCode != 0 || string(res16.Stderr) != wantWarn {
		t.Fatalf("16 stored refs: exit=%d stderr=%q want %q", res16.ExitCode, res16.Stderr, wantWarn)
	}
	if binaryfixture.MaskContextRefsOutput(res16.Stdout) != binaryfixture.MaskContextRefsOutput(resNoAttr.Stdout) {
		t.Fatalf("stdout differed on truncated attribution:\n%s\nvs\n%s", res16.Stdout, resNoAttr.Stdout)
	}
	binaryfixture.ScanSentinels(t, "16-stored-truncated", res16.Stdout, res16.Stderr)
	_, run16, _ := parseReviewEnvelope(res16)
	wantWire16 := append([]string{*runsListProjectRef, "aq:mulgae:run:" + run16}, fourteen...)
	if got := withAttr.RequestContextRefs("mulgae-" + run16); !slices.Equal(got, wantWire16) {
		t.Fatalf("16 stored refs wire = %v, want %v", got, wantWire16)
	}
	// Stored manifest/status must preserve ALL 16 caller refs unchanged.
	obs16 := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, binaryfixture.CanonicalTestTempDir(t), binaryfixture.RunsPathOnly, "status", "--run", run16, "--output", "aquarium-json", "--project-root", project)
	var obsDoc struct {
		Data struct {
			ContextRefs []string `json:"context_refs"`
		} `json:"data"`
	}
	if err := json.Unmarshal(obs16.Stdout, &obsDoc); err != nil || obs16.ExitCode != 0 {
		t.Fatalf("aquarium-json status: exit=%d err=%v out=%s", obs16.ExitCode, err, obs16.Stdout)
	}
	wantStored16 := append(slices.Clone(fourteen), "aq:"+binaryfixture.ContextRefsSentinel+":amb:15", "aq:"+binaryfixture.ContextRefsSentinel+":amb:16")
	if !slices.Equal(obsDoc.Data.ContextRefs, wantStored16) {
		t.Fatalf("stored context_refs truncated unexpectedly: got %v, want %v", obsDoc.Data.ContextRefs, wantStored16)
	}
	// Public native status, inspect, runs list must expose NO attribution refs.
	for _, args := range [][]string{
		{"status", "--run", run16, "--output", "json"},
		{"status", "--run", run16, "--output", "human"},
		{"inspect", "--run", run16, "--output", "json"},
		{"runs", "list", "--output", "json"},
		{"runs", "list", "--output", "human"},
	} {
		r := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, binaryfixture.RunsPathOnly, args...)
		if r.ExitCode != 0 {
			t.Fatalf("%v failed: exit=%d stderr=%s", args, r.ExitCode, r.Stderr)
		}
		binaryfixture.ScanSentinels(t, fmt.Sprintf("public %v", args), r.Stdout, r.Stderr)
	}

	// 4. Context ref repeating project_ref (14 explicit + project_ref via ambient) ->
	//    deduplicated before cap, 16 wire refs, 0 dropped, 0 stderr.
	envRepeatProj := withAmbient(envAttr, binaryfixture.AmbientDocument([]any{*runsListProjectRef}))
	resRepeat := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, envRepeatProj, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, binaryfixture.ContextRefsFlags(fourteen)...)...)
	if resRepeat.ExitCode != 0 || len(resRepeat.Stderr) != 0 {
		t.Fatalf("project_ref repeat: exit=%d stderr=%q", resRepeat.ExitCode, resRepeat.Stderr)
	}
	_, runRepeat, _ := parseReviewEnvelope(resRepeat)
	wantRepeat := append([]string{*runsListProjectRef, "aq:mulgae:run:" + runRepeat}, fourteen...)
	if got := withAttr.RequestContextRefs("mulgae-" + runRepeat); !slices.Equal(got, wantRepeat) {
		t.Fatalf("project_ref repeat wire = %v, want %v", got, wantRepeat)
	}

	// 5. Selective resume: exports child's own run ref, excludes parent_run_ref
	//    even when passed in context_refs without counting as a drop (0 stderr).
	partialProviders := binaryfixture.CanonicalTestTempDir(t)
	partialBundle, partialNode, partialLauncher := binaryfixture.FakeZCodeAppPaths(partialProviders)
	binaryfixture.BuildFakeZCodeWithReport(t, source, partialNode, partialLauncher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "partial.jsonl"), "resume-mixed-parent", "", binaryfixture.ContextRefsReport)
	partialProject := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "resume-project")
	binaryfixture.InitializeReviewGitRepository(t, partialProject)
	binaryfixture.CommitReviewTarget(t, partialProject)
	envPartial := binaryfixture.IsolatedMulgaeEnvWithController(t, native, partialProviders, withAttr.Home)
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, partialProject, envPartial, "zcode", "logic,security", partialBundle)
	partialProjectRef := readRunsListProjectRef(partialProject)
	if partialProjectRef == nil {
		t.Fatal("partial project missing project_ref")
	}

	parentRes := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, partialProject, envPartial, "review", "--head", "--roles", "logic,security", "--output", "json")
	if parentRes.ExitCode != 4 {
		t.Fatalf("partial parent expected exit 4, got %d stderr=%s", parentRes.ExitCode, parentRes.Stderr)
	}
	_, parentRunID, _ := parseReviewEnvelope(parentRes)
	parentRunRef := "aq:mulgae:run:" + parentRunID

	// Rebuild fake provider in success mode for the resume.
	binaryfixture.BuildFakeZCodeWithReport(t, source, partialNode, partialLauncher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "resume-ok.jsonl"), "success", "", binaryfixture.ContextRefsReport)
	resumeExplicit := binaryfixture.ContextRefsSequence("res", 14)
	envResume := withAmbient(envPartial, binaryfixture.AmbientDocument([]any{parentRunRef}))
	resumeRes := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, partialProject, envResume, append([]string{"review", "--resume-run", parentRunID, "--output", "json"}, binaryfixture.ContextRefsFlags(resumeExplicit)...)...)
	if resumeRes.ExitCode != 0 || len(resumeRes.Stderr) != 0 {
		t.Fatalf("selective resume: exit=%d stderr=%q stdout=%s", resumeRes.ExitCode, resumeRes.Stderr, resumeRes.Stdout)
	}
	_, childRunID, _ := parseReviewEnvelope(resumeRes)
	wantResumeWire := append([]string{*partialProjectRef, "aq:mulgae:run:" + childRunID}, resumeExplicit...)
	gotResumeWire := withAttr.RequestContextRefs("mulgae-" + childRunID)
	if !slices.Equal(gotResumeWire, wantResumeWire) {
		t.Fatalf("selective resume wire = %v, want %v", gotResumeWire, wantResumeWire)
	}
	if slices.Contains(gotResumeWire, parentRunRef) {
		t.Fatalf("selective resume exported parent_run_ref %s in %v", parentRunRef, gotResumeWire)
	}

	// 6. Non-Git root (--workspace): project_ref omitted, matches runs list (null).
	nonGitProviders := binaryfixture.CanonicalTestTempDir(t)
	nonGitBundle, nonGitNode, nonGitLauncher := binaryfixture.FakeZCodeAppPaths(nonGitProviders)
	const emptyWorktreeReport = "# __ROLE__ role report\n\n```json\n" +
		`{"schema_version":"mulgae-provider-review-output.v1","summary":"No findings on workspace.","completeness":"complete","limitations":[],"findings":[]}` + "\n```\n"
	binaryfixture.BuildFakeZCodeWithReport(t, source, nonGitNode, nonGitLauncher, filepath.Join(binaryfixture.CanonicalTestTempDir(t), "nongit.jsonl"), "success", "", emptyWorktreeReport)
	envNonGit := binaryfixture.IsolatedMulgaeEnvWithController(t, native, nonGitProviders, withAttr.Home)
	nonGitProject := filepath.Join(binaryfixture.CanonicalTestTempDir(t), "non-git-project")
	if err := os.MkdirAll(nonGitProject, 0700); err != nil {
		t.Fatal(err)
	}
	binaryfixture.MustWriteTestFile(t, filepath.Join(nonGitProject, "review.go"), []byte("package review\n\nconst state = \"after\"\n"))
	binaryfixture.InitializeOfflineProvidersForRoles(t, binary, nonGitProject, envNonGit, "zcode", "logic", nonGitBundle)
	if ref := readRunsListProjectRef(nonGitProject); ref != nil {
		t.Fatalf("non-Git runs list project_ref = %v, want nil", *ref)
	}
	resNonGit := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, nonGitProject, envNonGit, "review", "--workspace", "--roles", "logic", "--output", "json")
	if resNonGit.ExitCode != 0 || len(resNonGit.Stderr) != 0 {
		t.Fatalf("non-Git review: exit=%d stderr=%q stdout=%s", resNonGit.ExitCode, resNonGit.Stderr, resNonGit.Stdout)
	}
	_, runNonGit, _ := parseReviewEnvelope(resNonGit)
	wantNonGitWire := []string{"aq:mulgae:run:" + runNonGit}
	if got := withAttr.RequestContextRefs("mulgae-" + runNonGit); !slices.Equal(got, wantNonGitWire) {
		t.Fatalf("non-Git wire refs = %v, want %v", got, wantNonGitWire)
	}

	// 7. No-change review (--stage on clean index) with 16 refs -> 0 lock acquires, 0 stderr truncation warning.
	acquiresBeforeNoChange := len(withAttr.RawAcquireBodies())
	resNoChange := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, env16, append([]string{"review", "--stage", "--roles", "logic", "--output", "json"}, binaryfixture.ContextRefsFlags(fourteen)...)...)
	if resNoChange.ExitCode != 0 || len(resNoChange.Stderr) != 0 {
		t.Fatalf("no-change review: exit=%d stderr=%q stdout=%s", resNoChange.ExitCode, resNoChange.Stderr, resNoChange.Stdout)
	}
	if len(withAttr.RawAcquireBodies()) != acquiresBeforeNoChange {
		t.Fatalf("no-change review issued lock acquire")
	}

	// 8. Borrowed grant (HAEPARI_LOCK_GRANT / v3): sends 0 acquires, adds no
	//    attribution, preserves parent attribution, emits 0 truncation warnings.
	parentClient := haepari.NewClient(haepari.Config{RawHome: withAttr.Home})
	pSess, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	pRun, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	pPayload, _ := ports.NewReviewLockRequestPayload(pSess, pRun, nil)
	pRefs, _ := domain.ParseContextRefs([]string{"aq:parent:owner:1"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := parentClient.Hello(ctx); err != nil {
		t.Fatal(err)
	}
	pReply, err := parentClient.Acquire(ctx, pPayload.CanonicalJSON, pRefs)
	if err != nil || pReply.Current.State != ports.ReviewLockStateGranted {
		t.Fatalf("parent acquire: %v / %+v", err, pReply)
	}
	defer func() { _, _ = parentClient.Release(context.Background(), pReply.Current.GrantID) }()
	acquiresBeforeBorrow := len(withAttr.RawAcquireBodies())
	envBorrow := append(slices.Clone(env16), "HAEPARI_LOCK_GRANT="+withAttr.ActiveGrantJSON())
	resBorrow := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, envBorrow, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, binaryfixture.ContextRefsFlags(fourteen)...)...)
	if resBorrow.ExitCode != 0 || len(resBorrow.Stderr) != 0 {
		t.Fatalf("borrowed review: exit=%d stderr=%q stdout=%s", resBorrow.ExitCode, resBorrow.Stderr, resBorrow.Stdout)
	}
	if len(withAttr.RawAcquireBodies()) != acquiresBeforeBorrow {
		t.Fatalf("borrowed review issued lock acquire")
	}
	if got := withAttr.RequestContextRefs(pPayload.RequestKey); !slices.Equal(got, []string{"aq:parent:owner:1"}) {
		t.Fatalf("borrowed review altered parent attribution: %v", got)
	}
	borrowSess, borrowRun, _ := parseReviewEnvelope(resBorrow)
	rawBorrowIntent, err := os.ReadFile(filepath.Join(project, ".mulgae", artifactwire.DiagnosticHaepariLockIntentPath(borrowSess, borrowRun)))
	if err != nil {
		t.Fatal(err)
	}
	var borrowIntent artifactwire.HaepariLockIntentWireV3
	if err := json.Unmarshal(rawBorrowIntent, &borrowIntent); err != nil || borrowIntent.SchemaVersion != artifactwire.HaepariLockIntentSchemaV3 {
		t.Fatalf("borrowed child intent = %s (%v)", rawBorrowIntent, err)
	}
	_, _ = parentClient.Release(ctx, pReply.Current.GrantID)

	// 9. Foreground & async MCP with attribution/v1: sends attribution on wire,
	//    exposes zero attribution refs in MCP tool results.
	mcpCtx, cancelMCP := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancelMCP)
	mcpClient := binaryfixture.StartCoordinationMCP(t, mcpCtx, binary, project, envAttr)
	mcpInput := map[string]any{
		"target":       map[string]any{"kind": "head"},
		"roles":        []string{"logic"},
		"context_refs": []string{"aq:" + binaryfixture.ContextRefsSentinel + ":mcp-attr:1"},
	}
	fgRes, err := mcpClient.Tool("run_review", mcpInput)
	if err != nil || fgRes["outcome"] != "success" {
		t.Fatalf("MCP run_review: %v / %v", fgRes, err)
	}
	fgRaw, _ := json.Marshal(fgRes)
	binaryfixture.ScanSentinels(t, "MCP run_review", fgRaw)
	fgRunID := fgRes["data"].(map[string]any)["run_id"].(string)
	wantMCPFG := []string{*runsListProjectRef, "aq:mulgae:run:" + fgRunID, "aq:" + binaryfixture.ContextRefsSentinel + ":mcp-attr:1"}
	if got := withAttr.RequestContextRefs("mulgae-" + fgRunID); !slices.Equal(got, wantMCPFG) {
		t.Fatalf("MCP run_review wire refs = %v, want %v", got, wantMCPFG)
	}

	asyncStart, err := mcpClient.Tool("start_review", mcpInput)
	if err != nil || asyncStart["outcome"] != "success" {
		t.Fatalf("MCP start_review: %v / %v", asyncStart, err)
	}
	asyncStartRaw, _ := json.Marshal(asyncStart)
	binaryfixture.ScanSentinels(t, "MCP start_review", asyncStartRaw)
	invID := asyncStart["data"].(map[string]any)["invocation_id"].(string)
	asyncDone, err := mcpClient.Tool("await_review", map[string]any{"invocation_id": invID})
	if err != nil || asyncDone["outcome"] != "success" {
		t.Fatalf("MCP await_review: %v / %v", asyncDone, err)
	}
	asyncDoneRaw, _ := json.Marshal(asyncDone)
	binaryfixture.ScanSentinels(t, "MCP await_review", asyncDoneRaw)
	asyncRunID := asyncDone["data"].(map[string]any)["run_id"].(string)
	wantMCPAsync := []string{*runsListProjectRef, "aq:mulgae:run:" + asyncRunID, "aq:" + binaryfixture.ContextRefsSentinel + ":mcp-attr:1"}
	if got := withAttr.RequestContextRefs("mulgae-" + asyncRunID); !slices.Equal(got, wantMCPAsync) {
		t.Fatalf("MCP start_review wire refs = %v, want %v", got, wantMCPAsync)
	}

	// 10. Coordination failure/error response exposes no attribution refs.
	disconnected := haeparifixture.New(t)
	disconnected.SetAttributionV1(true)
	disconnected.Disconnect()
	envDisconnected := binaryfixture.IsolatedMulgaeEnvWithController(t, native, providers, disconnected.Home)
	errRes := binaryfixture.RunMulgaeBinaryWithEnv(t, binary, project, envDisconnected, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, binaryfixture.ContextRefsFlags(fourteen)...)...)
	if errRes.ExitCode == 0 {
		t.Fatalf("expected disconnected controller review to fail, got exit=0 stdout=%s", errRes.Stdout)
	}
	binaryfixture.ScanSentinels(t, "coordination-error-response", errRes.Stdout, errRes.Stderr)
	if !bytes.Contains(errRes.Stdout, []byte("haepari_readiness_failed")) {
		t.Fatalf("expected bounded coordination reason in error output, got %s", errRes.Stdout)
	}
}
