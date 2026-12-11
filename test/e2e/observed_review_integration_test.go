//go:build darwin && arm64

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/testsupport/haeparifixture"
)

const (
	observedCLIRef = "aq:example:task:T116-cli"
	observedMCPRef = "aq:example:task:T116-mcp"
)

// observedReviewSetup supplies the lock controller behind an observed-review
// scenario and the observer's cadence floors.
type observedReviewSetup struct {
	binary string
	source string
	// environment returns the review environment for a provider directory.
	environment func(providers string) []string
	// lockStates returns the state of every review-lock request and a
	// document that shows them.
	lockStates func(ctx context.Context) ([]string, []byte)
	// onHeld, when set, inspects the lock document once a holder is granted.
	onHeld      func(document []byte)
	statusFloor time.Duration
	runsFloor   time.Duration
}

// TestIntegrationObservedReviewBinary observes a CLI review and an attached
// MCP review, each with an explicit context ref, from new directories with
// only PATH set. A holder review on another project keeps the review lock, so
// each observed review stays queued until the holder is interrupted; then it
// commits, and Gul's consumer bodies are replayed on its root.
func TestIntegrationObservedReviewBinary(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	native := integrationNativeHome(t, binary)
	controller := haeparifixture.New(t)
	observedReviewScenario(t, observedReviewSetup{
		binary: binary,
		source: source,
		environment: func(providers string) []string {
			return withHaepariHome(isolatedMulgaeEnvWith(t, native, providers), controller.Home)
		},
		lockStates: func(context.Context) ([]string, []byte) {
			requests := controller.Requests()
			states := make([]string, len(requests))
			for index, request := range requests {
				states[index] = request.State
			}
			return states, fmt.Appendf(nil, "%+v", requests)
		},
	})
}

func newObservationBinary(t *testing.T, binary string) observationBinary {
	t.Helper()
	validator, err := jsonschema.New(context.Background(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	versioned := runMulgaeBinaryWithEnv(t, binary, canonicalTestTempDir(t), runsPathOnly, "version", "--json")
	var handshake observationHandshake
	if err := json.Unmarshal(versioned.stdout, &handshake); err != nil || versioned.exitCode != 0 || len(handshake.Errors) == 0 {
		t.Fatalf("version --json = %d %s: %v", versioned.exitCode, versioned.stdout, err)
	}
	o := observationBinary{t: t, binary: binary, validator: validator, version: handshake.Version, exits: map[string]int{}}
	for _, row := range handshake.Errors {
		o.exits[row.Code] = row.ExitCode
	}
	return o
}

func observedReviewScenario(t *testing.T, setup observedReviewSetup) {
	o := newObservationBinary(t, setup.binary)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	// Registered before the MCP client, whose cleanup closes its input and
	// waits for the server before the context ends.
	t.Cleanup(cancel)

	newProject := func(mode string) (string, []string) {
		providers := canonicalTestTempDir(t)
		bundle, node, launcher := fakeZCodeAppPaths(providers)
		buildFakeZCodeWithReport(t, setup.source, node, launcher, filepath.Join(canonicalTestTempDir(t), "provider.jsonl"), mode, "", contextRefsReport)
		environment := setup.environment(providers)
		project := canonicalTestTempDir(t)
		initializeReviewGitRepository(t, project)
		commitReviewTarget(t, project)
		initializeOfflineProvidersForRoles(t, setup.binary, project, environment, "zcode", "logic", bundle)
		return project, environment
	}
	project, environment := newProject("success")
	// The holder's provider waits until it is cancelled.
	holderProject, holderEnvironment := newProject("wait_review")
	contextRead := o.observe(project, "context")
	binding, _ := contextRead.data()["project_binding"].(string)
	if contextRead.exitCode != 0 || binding == "" {
		t.Fatalf("context = %d %s", contextRead.exitCode, contextRead.stdout)
	}

	waitLock := func(label string, ready func(granted, queued int) bool) []byte {
		t.Helper()
		for {
			states, document := setup.lockStates(ctx)
			if ready(countState(states, "granted"), countState(states, "queued")) {
				t.Logf("[observed] %s: %s", label, bytes.TrimSpace(document))
				return document
			}
			select {
			case <-ctx.Done():
				t.Fatalf("%s: %s", label, document)
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	hold := func() *runningBinary {
		t.Helper()
		holder := startMulgaeBinaryWithEnv(t, ctx, setup.binary, holderProject, holderEnvironment, "review", "--head", "--roles", "logic", "--output", "json")
		document := waitLock("holder granted", func(granted, queued int) bool { return granted == 1 && queued == 0 })
		if setup.onHeld != nil {
			setup.onHeld(document)
		}
		return holder
	}
	release := func(holder *runningBinary) {
		t.Helper()
		if err := holder.command.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		result := waitMulgaeBinary(t, holder)
		t.Logf("[observed] holder interrupted: exit %d", result.exitCode)
		if result.exitCode == 0 {
			t.Fatalf("interrupted holder exited 0: %s", result.stdout)
		}
	}
	rows := func(read observedRead) []map[string]any {
		t.Helper()
		if read.exitCode != 0 {
			t.Fatalf("runs list = %d %s", read.exitCode, read.stdout)
		}
		listed, _ := read.data()["runs"].([]any)
		out := make([]map[string]any, len(listed))
		for index, row := range listed {
			out[index] = row.(map[string]any)
		}
		return out
	}
	only := func(ref string) map[string]any {
		t.Helper()
		read := o.observe(project, "runs", "list", "--limit", "20", "--context-ref", ref)
		listed := rows(read)
		if len(listed) != 1 {
			t.Fatalf("runs list --context-ref %s = %s", ref, read.stdout)
		}
		if read.data()["project_binding"] != binding || !strings.HasPrefix(fmt.Sprint(read.data()["project_ref"]), "aq:git:repo:") {
			t.Fatalf("runs list project = %s", read.stdout)
		}
		return listed[0]
	}
	requireRefs := func(label string, value any, ref string) {
		t.Helper()
		if refs, _ := value.([]any); len(refs) != 1 || refs[0] != ref {
			t.Fatalf("%s context_refs = %v, want [%s]", label, value, ref)
		}
	}
	requireQueuedRow := func(label string, row map[string]any, run, ref string) {
		t.Helper()
		if row["run_id"] != run || row["kind"] != "diagnostic_status_read" || row["diagnostic_only"] != true || row["run_state"] != "running" || row["last_seq"] != float64(0) {
			t.Fatalf("%s row = %v", label, row)
		}
		requireRefs(label+" row", row["context_refs"], ref)
	}
	requireQueuedStatus := func(label, run, ref string) {
		t.Helper()
		read := o.observe(project, "status", "--run", run)
		data := read.data()
		source, _ := read.document["source"].(map[string]any)
		if read.exitCode != 0 || data["kind"] != "diagnostic_status_read" || data["run_state"] != "running" || data["last_seq"] != float64(0) || source["sequence"] != float64(0) {
			t.Fatalf("%s status = %d %s", label, read.exitCode, read.stdout)
		}
		requireRefs(label+" status", data["context_refs"], ref)
		t.Logf("[observed] %s status: running, last_seq 0", label)
	}
	// heldPhase observes a queued run across both cadence floors.
	heldPhase := func(run, ref string, queuedAt time.Time) {
		t.Helper()
		requireQueuedStatus("queued t0", run, ref)
		if setup.statusFloor > 0 {
			time.Sleep(setup.statusFloor)
			requireQueuedStatus(fmt.Sprintf("queued t+%s", setup.statusFloor), run, ref)
		}
		time.Sleep(time.Until(queuedAt.Add(setup.runsFloor)))
		requireQueuedRow("queued after the runs floor", only(ref), run, ref)
		t.Logf("[observed] runs list after %s: still queued", time.Since(queuedAt).Round(time.Second))
	}
	// follow polls status at the status floor until the committed terminal
	// document, then reads the receipt from inspect: a status document does
	// not carry it.
	follow := func(run, ref string) string {
		t.Helper()
		started := time.Now()
		for {
			read := o.observe(project, "status", "--run", run)
			data := read.data()
			state, _ := data["run_state"].(string)
			if read.exitCode == 0 && data["kind"] == "status_read" && data["publication_status"] == "committed" && state != "pending" && state != "running" {
				inspected := o.observe(project, "inspect", "--run", run, "--severity", "low", "--limit", "100")
				receipt, _ := inspected.data()["publication_receipt"].(string)
				source, _ := read.document["source"].(map[string]any)
				if inspected.exitCode != 0 || receipt == "" || source["revision"] != receipt {
					t.Fatalf("terminal status %s with inspect %s", read.stdout, inspected.stdout)
				}
				requireRefs("terminal status", data["context_refs"], ref)
				requireRefs("inspect", inspected.data()["context_refs"], ref)
				t.Logf("[observed] terminal after %s: run_state %s, source.revision equals the inspect receipt", time.Since(started).Round(100*time.Millisecond), state)
				return receipt
			}
			if read.exitCode != 0 || time.Since(started) > 2*time.Minute {
				t.Fatalf("status never reached a committed terminal state: %d %s", read.exitCode, read.stdout)
			}
			time.Sleep(max(setup.statusFloor, 200*time.Millisecond))
		}
	}

	// CLI leg.
	holder := hold()
	observed := startMulgaeBinaryWithEnv(t, ctx, setup.binary, project, environment, "review", "--head", "--roles", "logic", "--context-ref", observedCLIRef, "--output", "json")
	waitLock("CLI review queued", func(_, queued int) bool { return queued == 1 })
	queuedAt := time.Now()
	queuedRow := only(observedCLIRef)
	run, _ := queuedRow["run_id"].(string)
	requireQueuedRow("CLI queued", queuedRow, run, observedCLIRef)
	if listed := rows(o.observe(project, "runs", "list", "--limit", "20", "--context-ref", "aq:example:task:none")); len(listed) != 0 {
		t.Fatalf("non-matching filter = %v", listed)
	}
	heldPhase(run, observedCLIRef, queuedAt)
	release(holder)
	receipt := follow(run, observedCLIRef)
	result := waitMulgaeBinary(t, observed)
	if result.exitCode != 0 || bytes.Contains(result.stdout, []byte(observedCLIRef)) || bytes.Contains(result.stderr, []byte(observedCLIRef)) {
		t.Fatalf("observed review = %d %s %s", result.exitCode, result.stdout, result.stderr)
	}
	time.Sleep(time.Until(queuedAt.Add(2 * setup.runsFloor)))
	committed := only(observedCLIRef)
	if committed["run_id"] != run || committed["kind"] != "status_read" || committed["diagnostic_only"] != false || committed["publication_status"] != "committed" {
		t.Fatalf("committed row = %v", committed)
	}
	requireRefs("committed row", committed["context_refs"], observedCLIRef)
	found := o.observe(project, "findings", "--run", run, "--expected-publication-receipt", receipt, "--severity", "low", "--limit", "100")
	findings, _ := found.data()["findings"].([]any)
	if found.exitCode != 0 || len(findings) != 1 {
		t.Fatalf("findings = %d %s", found.exitCode, found.stdout)
	}
	finding, _ := findings[0].(map[string]any)["id"].(string)
	t.Logf("[observed] CLI run committed with finding %s", finding)

	// MCP leg.
	holder = hold()
	client := startCoordinationMCP(t, ctx, setup.binary, project, environment)
	listedTools, err := client.rpc("tools/list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !startReviewTakesContextRefs(listedTools) {
		t.Fatalf("tools/list does not offer start_review context_refs: %s", listedTools)
	}
	started, err := client.rpc("tools/call", map[string]any{"name": "start_review", "arguments": map[string]any{"target": map[string]any{"kind": "head"}, "roles": []string{"logic"}, "context_refs": []string{observedMCPRef}}})
	if err != nil {
		t.Fatal(err)
	}
	var startedResult struct {
		Structured struct {
			Data map[string]any `json:"data"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal(started, &startedResult); err != nil {
		t.Fatal(err)
	}
	if keys := slices.Sorted(maps.Keys(startedResult.Structured.Data)); !slices.Equal(keys, []string{"cancellation_requested", "invocation_id", "state"}) {
		t.Fatalf("start_review data = %s", started)
	}
	waitLock("MCP review queued", func(_, queued int) bool { return queued == 1 })
	queuedAt = time.Now()
	mcpRow := only(observedMCPRef)
	mcpRun, _ := mcpRow["run_id"].(string)
	requireQueuedRow("MCP queued", mcpRow, mcpRun, observedMCPRef)
	if cross := only(observedCLIRef); cross["run_id"] != run {
		t.Fatalf("CLI ref filter = %v", cross)
	}
	heldPhase(mcpRun, observedMCPRef, queuedAt)
	release(holder)
	follow(mcpRun, observedMCPRef)
	awaited, err := client.rpc("tools/call", map[string]any{"name": "await_review", "arguments": map[string]any{"invocation_id": startedResult.Structured.Data["invocation_id"]}})
	if err != nil {
		t.Fatal(err)
	}
	var awaitedResult struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(awaited, &awaitedResult); err != nil || awaitedResult.Structured["outcome"] != "success" || !bytes.Contains(awaited, []byte(mcpRun)) {
		t.Fatalf("await_review = %s: %v", awaited, err)
	}
	for _, frame := range [][]byte{listedTools, started, awaited} {
		if bytes.Contains(frame, []byte(observedCLIRef)) || bytes.Contains(frame, []byte(observedMCPRef)) {
			t.Fatalf("MCP result frame carries a context ref: %s", frame)
		}
	}
	t.Logf("[observed] MCP run committed; no result frame carries a ref")

	// Gul replay on the root, which now holds two committed runs: the MCP
	// run first, then the CLI run.
	all := rows(o.observe(project, "runs", "list", "--limit", "20"))
	if len(all) != 2 || all[0]["run_id"] != mcpRun || all[1]["run_id"] != run {
		t.Fatalf("runs = %v", all)
	}
	first := o.observe(project, "runs", "list", "--limit", "1")
	cursor, _ := first.cursor().(string)
	if len(rows(first)) != 1 || cursor == "" {
		t.Fatalf("runs list --limit 1 = %s", first.stdout)
	}
	// Content reads resolve the finding, role, or requirement before they
	// check the receipt, so a stale receipt reaches the receipt check only
	// for an item the run holds.
	staleFinding := func(id string) string {
		if id == finding {
			return "publication_receipt_mismatch"
		}
		return "artifact_unavailable"
	}
	currentFinding := func(id string) string {
		if id == finding {
			return ""
		}
		return "artifact_unavailable"
	}
	o.replayGul(project, gulReplayBodies(gulRunA, run, gulReceiptA, gulReceiptB, gulRunsCursor, gulFindingsCursor), map[string]string{
		"runs-page-1":                    "",
		"runs-page-2":                    "cursor_invalid",
		"status-a":                       "artifact_unavailable",
		"status-b":                       "",
		"inspect-a":                      "artifact_unavailable",
		"inspect-b":                      "publication_receipt_mismatch",
		"findings-b-page-2":              "publication_receipt_mismatch",
		"read-finding-f001":              staleFinding("F001"),
		"read-finding-f001-continuation": staleFinding("F001"),
		"read-finding-f002":              staleFinding("F002"),
		"read-report-role":               "artifact_unavailable",
		"read-report-requirement":        "configuration_rejected",
	})
	t.Logf("[observed] Gul replay with run b = the CLI run and Gul's receipts: expected codes")
	current := gulReplayBodies(gulRunA, run, gulReceiptA, receipt, cursor, gulFindingsCursor)
	for _, body := range current {
		for index := 1; index < len(body.arguments); index++ {
			switch {
			case body.arguments[index-1] == "--role":
				body.arguments[index] = "logic"
			case body.arguments[index-1] == "--finding" && body.arguments[index] == "F001":
				body.arguments[index] = finding
			}
		}
	}
	replayed := o.replayGul(project, current, map[string]string{
		"runs-page-1":                    "",
		"runs-page-2":                    "",
		"status-a":                       "artifact_unavailable",
		"status-b":                       "",
		"inspect-a":                      "artifact_unavailable",
		"inspect-b":                      "",
		"findings-b-page-2":              "cursor_invalid",
		"read-finding-f001":              "",
		"read-finding-f001-continuation": "content_digest_mismatch",
		"read-finding-f002":              currentFinding("F002"),
		"read-report-role":               "",
		"read-report-requirement":        "configuration_rejected",
	})
	if page := rows(replayed["runs-page-2"]); len(page) != 1 || page[0]["run_id"] != run {
		t.Fatalf("runs page 2 = %v", page)
	}
	t.Logf("[observed] Gul replay with the committed receipt, role logic, finding %s and a real runs cursor: expected codes", finding)
}

func countState(states []string, want string) int {
	count := 0
	for _, state := range states {
		if state == want {
			count++
		}
	}
	return count
}

// startReviewTakesContextRefs reports whether every input branch of
// start_review in a tools/list result offers context_refs.
func startReviewTakesContextRefs(listed []byte) bool {
	type branch struct {
		Properties map[string]any `json:"properties"`
	}
	var result struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				OneOf []branch `json:"oneOf"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if json.Unmarshal(listed, &result) != nil {
		return false
	}
	for _, tool := range result.Tools {
		if tool.Name != "start_review" || len(tool.InputSchema.OneOf) == 0 {
			continue
		}
		for _, input := range tool.InputSchema.OneOf {
			if _, ok := input.Properties["context_refs"]; !ok {
				return false
			}
		}
		return true
	}
	return false
}
