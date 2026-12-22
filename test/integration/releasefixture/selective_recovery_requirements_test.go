//go:build darwin && arm64

package releasefixture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

const replacedResumeRequirements = "INVALID_REPLACEMENT_REQUIREMENTS_SENTINEL"

func TestIntegrationSelectiveRecoveryRequirements(t *testing.T) {
	t.Parallel()
	root := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	executable, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fixture binary sha256:%x supplied=%t", sha256.Sum256(executable), os.Getenv("MULGAE_E2E_BINARY") != "")

	retained := []string{"documentation", "logic", "maintainability", "product"}
	pending := []string{"security", "testing"}
	roles := append(slices.Clone(retained), pending...)
	input, report, stagedSource := selectiveRequirementsInputs(t, roles)
	inputDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(input))

	for _, transport := range []string{"cli", "mcp"} {
		t.Run(transport, func(t *testing.T) {
			project, providers := binaryfixture.CanonicalTestTempDir(t), binaryfixture.CanonicalTestTempDir(t)
			git := initializeSelectiveRequirementsGit(t, project, stagedSource)
			head, index := git("rev-parse", "HEAD"), git("diff", "--cached", "--binary", "--no-ext-diff")
			if len(index) == 0 {
				t.Fatal("fixture stage did not select a source change")
			}
			requirementsPath := filepath.Join(project, "requirements.json")
			binaryfixture.MustWriteTestFile(t, requirementsPath, input)

			bundle, companion, core := binaryfixture.FakeZCodeAppPaths(providers)
			journalDir := binaryfixture.CanonicalTestTempDir(t)
			parentLog, childLog := filepath.Join(journalDir, "parent.jsonl"), filepath.Join(journalDir, "child.jsonl")
			binaryfixture.BuildFakeZCodeFixture(t, root, companion, core, parentLog, "resume-mixed-parent", "", report, true)
			// Keep both observers alive until the attached server drains its panes.
			binaryfixture.StartFakeZCodeObserver(t, childLog, "")
			controller := haeparifixture.New(t)
			environment := binaryfixture.IsolatedMulgaeEnvWithController(t, binaryfixture.IntegrationNativeHome(t, binary), providers, controller.Home)
			binaryfixture.InitializeOfflineProvidersForRoles(t, binary, project, environment, "zcode", strings.Join(roles, ","), bundle)
			cli := func(exit int, args ...string) map[string]any {
				t.Helper()
				return binaryfixture.LoginFixtureCLI(t, binary, project, environment, exit, args...)["result"].(map[string]any)
			}
			binding := cli(0, "context")["project_binding"].(string)
			if binding == "" {
				t.Fatal("CLI context omitted the independent project binding")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			t.Cleanup(cancel)
			client := binaryfixture.StartCoordinationMCP(t, ctx, binary, project, environment)
			mcp := func(name string, args map[string]any) map[string]any {
				t.Helper()
				wire, err := client.Tool(name, args)
				if err != nil || wire["outcome"] != "success" || wire["error"] != nil {
					t.Fatalf("MCP %s: %#v (%v)", name, wire, err)
				}
				return wire["data"].(map[string]any)
			}
			if got := mcp("get_context", nil)["project_binding"]; got != binding {
				t.Fatalf("attached project binding = %v, want CLI binding %s", got, binding)
			}

			parentStart := len(binaryfixture.ReadFakeZCodeObservations(t, parentLog))
			var parent map[string]any
			if transport == "cli" {
				wire := binaryfixture.LoginFixtureCLI(t, binary, project, environment, 4, "review", "--stage", "--roles", strings.Join(roles, ","), "--requirements", "requirements.json", "--expected-project-binding", binding)
				if !binaryfixture.HasFixtureReason(wire, "login_required") {
					t.Fatalf("CLI parent omitted the login reason: %#v", wire)
				}
				parent = wire["result"].(map[string]any)
			} else {
				parent = mcp("run_review", map[string]any{
					"target": map[string]any{"kind": "stage"}, "roles": roles,
					"requirements_path": "requirements.json", "expected_project_binding": binding,
				})
				if parent["terminal_exit_code"] != float64(4) || parent["coverage_status"] != "incomplete" {
					t.Fatalf("MCP parent did not report a published incomplete result: %#v", parent)
				}
				if got := decodeSelectiveRequirements[[]string](t, parent["selected_roles"]); !slices.Equal(sortedStrings(got), roles) {
					t.Fatalf("MCP parent selected roles = %v, want %v", got, roles)
				}
			}
			parentID := parent["run_id"].(string)
			if parent["run_manifest_uri"] == nil || len(parent["role_report_uris"].([]any)) != len(retained) {
				t.Fatalf("parent did not publish 4 of 6 roles: %#v", parent)
			}

			inspect := func(run, receipt string) query.Inspection {
				t.Helper()
				args := []string{"inspect", "--run", run, "--expected-project-binding", binding}
				if receipt != "" {
					args = append(args, "--expected-publication-receipt", receipt)
				}
				return decodeSelectiveRequirements[query.Inspection](t, cli(0, args...))
			}
			parentPage := inspect(parentID, "")
			assertSelectiveRequirementsPage(t, parentPage, roles, pending, inputDigest, "mulgae-requirements-read.v1")
			if parentPage.RunType != "review" || parentPage.CoverageStatus != "incomplete" || parentPage.PublicationAuthority != "P2" {
				t.Fatalf("wrong verified parent publication: %s / %s / %s", parentPage.RunType, parentPage.CoverageStatus, parentPage.PublicationAuthority)
			}
			verifiedParent := mcp("inspect_review", map[string]any{
				"run_id": parentID, "expected_project_binding": binding, "expected_publication_receipt": parentPage.PublicationReceipt,
			})
			mcpParentPage := decodeSelectiveRequirements[query.Inspection](t, verifiedParent)
			assertSelectiveRequirementsPage(t, mcpParentPage, roles, pending, inputDigest, "mulgae-requirements-read.v1")
			if mcpParentPage.Receipt.SchemaVersion != "mulgae-publication-receipt.v2" ||
				mcpParentPage.PublicationReceipt != parentPage.PublicationReceipt ||
				!reflect.DeepEqual(mcpParentPage.Requirements, parentPage.Requirements) {
				t.Fatal("CLI and MCP disagree on the verified parent receipt or requirements")
			}
			type roleFailure struct {
				Role             string `json:"role"`
				ProviderInstance string `json:"provider_instance"`
				Stage            string `json:"stage"`
				Reason           string `json:"reason_code"`
				Class            string `json:"class"`
				AttemptCount     int    `json:"attempt_count"`
			}
			failures := decodeSelectiveRequirements[[]roleFailure](t, verifiedParent["role_failures"])
			if transport == "mcp" && !slices.Equal(failures, decodeSelectiveRequirements[[]roleFailure](t, parent["role_failures"])) {
				t.Fatal("MCP parent execution and verified inspection disagree on role failures")
			}
			var failedRoles []string
			for _, failure := range failures {
				if failure.Stage != "execution" || failure.Reason != "login_required" || failure.Class != "auth" ||
					failure.ProviderInstance != "zcode-"+failure.Role || failure.AttemptCount != 1 {
					t.Fatalf("wrong parent failure: %+v", failure)
				}
				failedRoles = append(failedRoles, failure.Role)
			}
			if !slices.Equal(sortedStrings(failedRoles), pending) {
				t.Fatalf("parent execution login failures = %v, want %v", failedRoles, pending)
			}
			parentBefore := binaryfixture.ReadFakeZCodeObservations(t, parentLog)
			parentCounts := assertSelectiveInvocationJournal(t, parentBefore[parentStart:], roles, roles)
			binaryfixture.MustWriteTestFile(t, requirementsPath, []byte(replacedResumeRequirements))
			private := filepath.Join(project, ".mulgae")
			privateBefore := contextFixtureFiles(t, private)
			requestsBefore := controller.HTTPRequestCount()
			if requestsBefore == 0 {
				t.Fatal("parent did not exercise the observed Haepari controller")
			}
			resumeArgs := map[string]any{"resume_run_id": parentID, "expected_project_binding": binding}
			var preflight map[string]any
			if transport == "cli" {
				preflight = cli(0, "review", "--resume-run", parentID, "--preflight", "--expected-project-binding", binding)["preflight"].(map[string]any)
			} else {
				preflight = mcp("preflight_review", resumeArgs)
			}
			if preflight["schema_version"] != "mulgae-review-preflight.v14" || preflight["qualification"] != "not_run" ||
				preflight["parent_run_id"] != parentID || preflight["parent_publication_receipt"] != parentPage.PublicationReceipt ||
				preflight["project_binding"] != binding {
				t.Fatalf("preflight lost its parent or binding: %#v", preflight)
			}
			accepted := decodeSelectiveRequirements[[]string](t, preflight["accepted_roles"])
			resumable := decodeSelectiveRequirements[[]string](t, preflight["pending_roles"])
			requirements := preflight["requirements"].(map[string]any)
			if !slices.Equal(sortedStrings(accepted), retained) || !slices.Equal(sortedStrings(resumable), pending) ||
				requirements["input_sha256"] != inputDigest || requirements["selected_count"] != float64(len(roles)) {
				t.Fatalf("preflight lost the 4/2 roster or inherited requirements: %#v", preflight)
			}
			if !reflect.DeepEqual(parentBefore, binaryfixture.ReadFakeZCodeObservations(t, parentLog)) ||
				controller.HTTPRequestCount() != requestsBefore || !reflect.DeepEqual(privateBefore, contextFixtureFiles(t, private)) {
				t.Fatal("resume preflight called the companion, core or Haepari, or changed the private state")
			}

			binaryfixture.InstallFakeZCodeFixture(t, root, companion, core, childLog, "success", "", report, true)
			childStart := len(binaryfixture.ReadFakeZCodeObservations(t, childLog))
			var child map[string]any
			if transport == "cli" {
				child = cli(0, "review", "--resume-run", parentID, "--expected-project-binding", binding)
			} else {
				invocation := mcp("start_review", resumeArgs)["invocation_id"]
				child = mcp("await_review", map[string]any{"invocation_id": invocation})
				if child["terminal_exit_code"] != float64(0) || child["invocation_id"] != invocation {
					t.Fatalf("MCP child lost terminal exit or invocation identity: %#v", child)
				}
			}
			childID := child["run_id"].(string)
			if childID == "" || childID == parentID || child["parent_run_id"] != parentID ||
				child["run_manifest_uri"] == nil || child["coverage_status"] != "complete" || len(child["role_report_uris"].([]any)) != len(roles) {
				t.Fatalf("resume did not publish the complete composite: %#v", child)
			}
			childCalls := binaryfixture.ReadFakeZCodeObservations(t, childLog)[childStart:]
			childCounts := assertSelectiveInvocationJournal(t, childCalls, pending, pending)
			for _, call := range childCalls {
				if strings.Contains(call.Prompt, replacedResumeRequirements) {
					t.Fatal("a resumed provider prompt leaked the replacement requirements")
				}
				if call.Purpose != "initial-review" {
					continue
				}
				owner := selectiveInvocationRole(t, call)
				for _, role := range roles {
					if strings.Contains(call.Prompt, selectiveRequirementText(role)) != (role == owner) {
						t.Fatalf("%s received incorrect original requirement for %s", owner, role)
					}
				}
			}
			if !reflect.DeepEqual(parentBefore, binaryfixture.ReadFakeZCodeObservations(t, parentLog)) {
				t.Fatal("child invoked the parent companion or core")
			}

			page := inspect(childID, "")
			page = inspect(childID, page.PublicationReceipt)
			assertSelectiveRequirementsPage(t, page, roles, nil, inputDigest, "mulgae-requirements-read.v2")
			if page.RunType != "composite" || page.Receipt.SchemaVersion != "mulgae-publication-receipt.v3" ||
				page.PublicationReceipt == parentPage.PublicationReceipt || page.PublicationAuthority != "P2" {
				t.Fatalf("wrong verified child receipt: %+v", page.Receipt)
			}
			peer := decodeSelectiveRequirements[query.Inspection](t, mcp("inspect_review", map[string]any{
				"run_id": childID, "expected_project_binding": binding, "expected_publication_receipt": page.PublicationReceipt,
			}))
			if !reflect.DeepEqual(page, peer) {
				t.Fatalf("CLI and MCP verified inspection differ for %s", childID)
			}
			assertSelectiveAttemptOrigins(t, page, parentPage, roles, retained)
			for _, publication := range []query.Inspection{parentPage, page} {
				saved, err := os.ReadFile(filepath.Join(private, publication.SessionID, publication.RunID, validation.RequirementsInputPath))
				if err != nil || !bytes.Equal(saved, input) {
					t.Fatalf("run %s changed the exact admitted input: %v", publication.RunID, err)
				}
			}
			for index, item := range page.Requirements.Items {
				if slices.Contains(retained, string(item.OwnerRole)) && item.ContentSHA256 != parentPage.Requirements.Items[index].ContentSHA256 {
					t.Fatalf("resumed child changed retained requirement %s", item.RequirementID)
				}
				assertSelectiveRequirementContent(t, cli, client, binding, peer, item)
			}
			if got := inspect(parentID, parentPage.PublicationReceipt); !reflect.DeepEqual(got, parentPage) {
				t.Fatal("resume changed the verified parent")
			}
			sourceAfter, err := os.ReadFile(filepath.Join(project, "review.go"))
			if err != nil || !bytes.Equal(sourceAfter, stagedSource) || !bytes.Equal(git("rev-parse", "HEAD"), head) ||
				!bytes.Equal(git("diff", "--cached", "--binary", "--no-ext-diff"), index) {
				t.Fatalf("resume changed the selected source or index: %v", err)
			}
			t.Logf("parent %s receipt=%s 4/6 assessed, child %s receipt=%s 6/6 assessed input=%s",
				parentID, parentPage.PublicationReceipt, childID, page.PublicationReceipt, inputDigest)
			t.Logf("preflight companion/core/Haepari/state deltas=0; parent calls=%v; child calls=%v", parentCounts, childCounts)
		})
	}
}

func initializeSelectiveRequirementsGit(t *testing.T, project string, staged []byte) func(...string) []byte {
	t.Helper()
	home, config, hooks, template := binaryfixture.CanonicalTestTempDir(t), binaryfixture.CanonicalTestTempDir(t), binaryfixture.CanonicalTestTempDir(t), binaryfixture.CanonicalTestTempDir(t)
	git := func(args ...string) []byte {
		t.Helper()
		command := exec.Command("/usr/bin/git", append([]string{"-c", "core.hooksPath=" + hooks}, args...)...)
		command.Dir = project
		command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "XDG_CONFIG_HOME=" + config, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return output
	}
	source := filepath.Join(project, "review.go")
	binaryfixture.MustWriteTestFile(t, source, []byte("package review\n\nconst state = \"before\"\n"))
	git("init", "--template="+template)
	git("add", "--", "review.go")
	git("-c", "user.name=Mulgae E2E", "-c", "user.email=mulgae-e2e@example.invalid", "-c", "commit.gpgSign=false", "commit", "-m", "baseline")
	binaryfixture.MustWriteTestFile(t, source, staged)
	git("add", "--", "review.go")
	return git
}

func selectiveRequirementText(role string) string {
	return "ORIGINAL_REQUIREMENT_" + strings.ToUpper(role)
}

func selectiveRequirementsInputs(t *testing.T, roles []string) (input []byte, report string, source []byte) {
	t.Helper()
	items := make([]map[string]any, 0, len(roles))
	for _, role := range roles {
		items = append(items, map[string]any{
			"id": role, "owner_role": role, "text": selectiveRequirementText(role), "acceptance_criteria": []string{"Check the selected index."},
		})
	}
	input, err := json.Marshal(map[string]any{"schema_version": "mulgae-requirements-input.v1", "requirements": items})
	if err != nil {
		t.Fatal(err)
	}
	const quote = "// Next returns the following integer.\nfunc Next(value int) int { return value - 1 }\n"
	wire, err := json.Marshal(map[string]any{
		"schema_version": "mulgae-provider-review-output.v3", "summary": "A verified assessment.",
		"completeness": "complete", "limitations": []any{}, "findings": []any{},
		"requirements": map[string]any{"schema_version": "mulgae-provider-requirements.v1", "assessments": []any{map[string]any{
			"requirement_id": "__ROLE__", "verdict": "unmet", "rationale": "The selected index subtracts one.",
			"examined_scope": "Selected review.go.", "limitations": []any{}, "reason": "",
			"evidence": []any{map[string]any{"current": map[string]any{
				"path": "review.go", "line_start": 5, "line_end": 6, "side": "index", "quote": quote,
			}}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	fence := strings.Repeat(string(rune(96)), 3)
	return input, "# Requirement assessment\n\n" + fence + "json\n" + string(wire) + "\n" + fence + "\n",
		[]byte("package review\n\nconst state = \"after\"\n\n" + quote)
}

func decodeSelectiveRequirements[T any](t *testing.T, wire any) T {
	t.Helper()
	var result T
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func sortedStrings(values []string) []string {
	result := slices.Clone(values)
	slices.Sort(result)
	return result
}

func selectiveInvocationRole(t *testing.T, call binaryfixture.FakeZCodeObservation) string {
	t.Helper()
	if call.Namespace == "" {
		return "shared"
	}
	instance, matched := strings.CutPrefix(call.Namespace, "provider-zcode-")
	role, suffix, split := strings.Cut(instance, "-")
	if !matched || !split || role == "" || suffix == "" {
		t.Fatalf("unrecognized invocation namespace %q (%s)", call.Namespace, call.Purpose)
	}
	return role
}

func assertSelectiveInvocationJournal(t *testing.T, calls []binaryfixture.FakeZCodeObservation, allowed, initial []string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	var reviewed []string
	for _, call := range calls {
		role := selectiveInvocationRole(t, call)
		switch call.Purpose {
		case "version", "check-desktop", "core-start":
			if role != "shared" {
				t.Fatalf("unexpected role %s for %s", role, call.Purpose)
			}
		case "prepare-isolated", "pane-start", "qualification", "initial-review", "repair", "extraction":
			if role == "shared" {
				t.Fatalf("unattributed companion invocation: %s", call.Purpose)
			}
		default:
			if !strings.HasPrefix(call.Purpose, "core:") {
				t.Fatalf("unclassified fixture invocation: %q", call.Purpose)
			}
		}
		if role != "shared" && !slices.Contains(allowed, role) {
			t.Fatalf("unexpected invocation for %s: %s", role, call.Purpose)
		}
		if call.Purpose == "initial-review" {
			reviewed = append(reviewed, role)
		}
		if !strings.HasPrefix(call.Purpose, "core:") {
			counts[role+"/"+call.Purpose]++
		} else {
			counts[role+"/core-rpc"]++
		}
	}
	if !slices.Equal(sortedStrings(reviewed), initial) || counts["shared/version"] == 0 || counts["shared/check-desktop"] == 0 ||
		counts["shared/core-start"] == 0 || counts["shared/core-rpc"] == 0 {
		t.Fatalf("missing or extra invocation evidence: initial=%v, want %v, counts=%v", reviewed, initial, counts)
	}
	for _, role := range initial {
		if counts[role+"/prepare-isolated"] == 0 || counts[role+"/pane-start"] == 0 || counts[role+"/core-rpc"] == 0 {
			t.Fatalf("missing pane or preparation evidence for %s: %v", role, counts)
		}
	}
	return counts
}

func assertSelectiveRequirementsPage(t *testing.T, page query.Inspection, roles, unverified []string, inputDigest, version string) {
	t.Helper()
	req := page.Requirements
	if page.Receipt == nil || page.PublicationReceipt == "" || req == nil || req.Receipt != *page.Receipt || req.SchemaVersion != version ||
		req.InputSHA256 == nil || *req.InputSHA256 != inputDigest || req.SelectedCount == nil || *req.SelectedCount != len(roles) ||
		req.EvaluatedCount == nil || *req.EvaluatedCount != len(roles)-len(unverified) || req.NextCursor != nil || len(req.Items) != len(roles) {
		t.Fatalf("wrong receipt or assessment counts for %s: %+v", page.RunID, req)
	}
	for index, item := range req.Items {
		role := roles[index]
		if item.RequirementID != role || string(item.OwnerRole) != role || item.ContentSHA256 == "" || item.ContentByteLength == 0 {
			t.Fatalf("wrong requirement metadata at %d: %+v", index, item)
		}
		if slices.Contains(unverified, role) {
			if item.Origin != "mulgae_derived" || item.Verdict != "unverified" {
				t.Fatalf("missing unverified placeholder: %+v", item)
			}
		} else if item.Origin != "provider" || item.Verdict != "unmet" {
			t.Fatalf("missing verified provider assessment: %+v", item)
		}
	}
}

func assertSelectiveAttemptOrigins(t *testing.T, child, parent query.Inspection, roles, retained []string) {
	t.Helper()
	if len(child.CompositeAttempts) != len(roles) {
		t.Fatalf("child has %d attempt references", len(child.CompositeAttempts))
	}
	var found []string
	seen := map[string]bool{}
	for _, attempt := range child.CompositeAttempts {
		found = append(found, attempt.Role)
		origin := child
		reused := slices.Contains(retained, attempt.Role)
		if reused {
			origin = parent
		}
		if attempt.Reused != reused || attempt.RunID != origin.RunID || attempt.SessionID != origin.SessionID ||
			attempt.ReviewID != origin.ReviewID || attempt.PublicationReceipt != origin.PublicationReceipt ||
			attempt.Availability != "verified" || attempt.AttemptID == "" || seen[attempt.AttemptID] {
			t.Fatalf("wrong or duplicate attempt reference: %+v", attempt)
		}
		seen[attempt.AttemptID] = true
	}
	if !slices.Equal(sortedStrings(found), roles) {
		t.Fatalf("attempt reference roster = %v, want %v", found, roles)
	}
}

func assertSelectiveRequirementContent(t *testing.T, cli func(int, ...string) map[string]any, client *binaryfixture.CoordinationMCP, binding string, page query.Inspection, item query.RequirementItem) {
	t.Helper()
	id := item.RequirementID
	args := []string{"read-report", "--run", page.RunID, "--requirement", id,
		"--expected-project-binding", binding, "--expected-publication-receipt", page.PublicationReceipt, "--expected-content-sha256", item.ContentSHA256}
	check := func(chunk query.ContentChunk, content string, offset int) {
		t.Helper()
		if chunk.RequirementID != id || chunk.RunID != page.RunID || chunk.PublicationReceipt != page.PublicationReceipt ||
			chunk.ContentSHA256 != item.ContentSHA256 || chunk.Offset != int64(offset) || chunk.TotalBytes != item.ContentByteLength ||
			chunk.ReturnedBytes != int64(len(content)) || len(content) == 0 || len(content) > 16*1024 {
			t.Fatalf("invalid content chunk metadata for %s at %d", id, offset)
		}
		end := chunk.Offset + chunk.ReturnedBytes
		if end > chunk.TotalBytes || (chunk.NextOffset == nil) != (end == chunk.TotalBytes) || chunk.NextOffset != nil && *chunk.NextOffset != end {
			t.Fatalf("invalid content continuation for %s at %d", id, offset)
		}
	}
	var cliBytes, mcpBytes []byte
	for {
		part := decodeSelectiveRequirements[query.ContentChunk](t, cli(0, append(slices.Clone(args), "--offset", strconv.Itoa(len(cliBytes)))...))
		check(part, part.Content, len(cliBytes))
		cliBytes = append(cliBytes, part.Content...)
		if part.NextOffset == nil {
			break
		}
	}
	uri := page.RequirementContentURIs[id]
	if uri == "" {
		t.Fatalf("MCP inspection did not issue a requirement URI for %s", id)
	}
	for uri != "" {
		wire, err := client.RPC("resources/read", map[string]string{"uri": uri})
		if err != nil {
			t.Fatal(err)
		}
		result := decodeSelectiveRequirements[struct {
			Contents []struct {
				Text string `json:"text"`
				Meta struct {
					query.ContentChunk
					ProjectBinding string `json:"project_binding"`
					NextURI        string `json:"io.mulgae/nextURI"`
				} `json:"_meta"`
			} `json:"contents"`
		}](t, wire)
		if len(result.Contents) != 1 {
			t.Fatalf("MCP resource returned %d parts for %s", len(result.Contents), id)
		}
		part := result.Contents[0]
		check(part.Meta.ContentChunk, part.Text, len(mcpBytes))
		if part.Meta.ProjectBinding != binding || (part.Meta.NextURI == "") != (part.Meta.NextOffset == nil) {
			t.Fatalf("MCP resource lost binding or continuation for %s", id)
		}
		mcpBytes = append(mcpBytes, part.Text...)
		uri = part.Meta.NextURI
	}
	if !bytes.Equal(cliBytes, mcpBytes) || fmt.Sprintf("sha256:%x", sha256.Sum256(cliBytes)) != item.ContentSHA256 ||
		bytes.Contains(cliBytes, []byte(replacedResumeRequirements)) {
		t.Fatalf("public requirement content differs, has a bad digest, or leaked the sentinel: %s", id)
	}
}
