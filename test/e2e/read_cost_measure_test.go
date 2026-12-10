//go:build darwin && arm64 && readcost

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/historical"
)

const (
	readCostWarmups  = 5
	readCostSamples  = 30
	statusBudget     = 200 * time.Millisecond
	listBudget       = 600 * time.Millisecond
	scalePointAdded  = 1000
	lineageSessions  = 1000
	nonMatchingRef   = "aq:test:ref:none"
	readCostListPage = "20"
)

type readCostStats struct {
	label string
	rows  int
	wall  []time.Duration
	cpu   []time.Duration
}

func nearestRank(values []time.Duration, quantile float64) time.Duration {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	index := int(math.Ceil(quantile*float64(len(sorted)))) - 1
	return sorted[max(index, 0)]
}

func (stats readCostStats) cpuAt(quantile float64) time.Duration {
	return nearestRank(stats.cpu, quantile)
}

func milliseconds(value time.Duration) string {
	return fmt.Sprintf("%.1f", float64(value)/float64(time.Millisecond))
}

// measureReadCost runs one read command from a new directory under
// env -i PATH=/usr/bin:/bin: five warm-up runs, then thirty measured runs, each
// required to exit with exit. It records wall time and the child's CPU
// (ru_utime + ru_stime).
func measureReadCost(t *testing.T, binary, label string, exit int, arguments ...string) readCostStats {
	t.Helper()
	cwd := canonicalTestTempDir(t)
	stats := readCostStats{label: label}
	for index := range readCostWarmups + readCostSamples {
		command := exec.Command(binary, arguments...)
		command.Dir, command.Env = cwd, runsPathOnly
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		start := time.Now()
		err := command.Run()
		wall := time.Since(start)
		var exitError *exec.ExitError
		if err != nil && !errors.As(err, &exitError) || command.ProcessState.ExitCode() != exit {
			t.Fatalf("%s: %v (want exit %d)\n%s\n%s", label, err, exit, stdout.Bytes(), stderr.Bytes())
		}
		if index < readCostWarmups {
			continue
		}
		stats.wall = append(stats.wall, wall)
		stats.cpu = append(stats.cpu, command.ProcessState.UserTime()+command.ProcessState.SystemTime())
		if index == readCostWarmups+readCostSamples-1 {
			var envelope struct {
				Result struct {
					Runs []json.RawMessage `json:"runs"`
				} `json:"result"`
			}
			if json.Unmarshal(stdout.Bytes(), &envelope) == nil && envelope.Result.Runs != nil {
				stats.rows = len(envelope.Result.Runs)
			} else {
				stats.rows = 1
			}
		}
	}
	t.Logf("| %s | %d | %s | %s | %s | %s | %s |", label, stats.rows,
		milliseconds(nearestRank(stats.wall, 0.5)), milliseconds(nearestRank(stats.wall, 0.95)), milliseconds(slices.Max(stats.wall)),
		milliseconds(stats.cpuAt(0.5)), milliseconds(stats.cpuAt(0.95)))
	return stats
}

func readCostContext(t *testing.T, label string) {
	t.Helper()
	output := func(name string, arguments ...string) string {
		raw, err := exec.Command(name, arguments...).Output()
		if err != nil {
			return "unavailable"
		}
		return strings.TrimSpace(string(raw))
	}
	t.Logf("[context] %s: load averages %s", label, output("/usr/sbin/sysctl", "-n", "vm.loadavg"))
}

func readCostVolume(t *testing.T, directory string) string {
	t.Helper()
	var stat syscall.Statfs_t
	if err := syscall.Statfs(directory, &stat); err != nil {
		t.Fatal(err)
	}
	fstype := string(bytes.TrimRight(func() []byte {
		raw := make([]byte, len(stat.Fstypename))
		for index, value := range stat.Fstypename {
			raw[index] = byte(value)
		}
		return raw
	}(), "\x00"))
	probe := filepath.Join(directory, "case-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sensitivity := "case-sensitive"
	if _, err := os.Stat(filepath.Join(directory, "CASE-PROBE")); err == nil {
		sensitivity = "case-insensitive"
	}
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	mount := string(bytes.TrimRight(func() []byte {
		raw := make([]byte, len(stat.Mntonname))
		for index, value := range stat.Mntonname {
			raw[index] = byte(value)
		}
		return raw
	}(), "\x00"))
	location := "unknown location"
	if info, err := exec.Command("/usr/sbin/diskutil", "info", "-plist", mount).Output(); err == nil {
		text := string(info)
		if index := strings.Index(text, "<key>Internal</key>"); index >= 0 {
			if strings.HasPrefix(strings.TrimSpace(text[index+len("<key>Internal</key>"):]), "<true/>") {
				location = "internal"
			} else {
				location = "external"
			}
		}
	}
	return fstype + ", " + sensitivity + ", " + location
}

func artifactBytes(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return total
}

type readCostPopulationA struct {
	project, committed, composite, running string
	runs                                   int
}

// buildReadCostPopulationA records 120 offline reviews through the built
// binary: 95 committed across every target kind (5 of them incomplete), 5
// live composites, and 10 failed, 5 cancelled and 5 stale running
// diagnostic-only runs.
func buildReadCostPopulationA(t *testing.T, fixture runsFixture) readCostPopulationA {
	t.Helper()
	providers := canonicalTestTempDir(t)
	partial, bundle := fixture.provider(providers, "resume-mixed-parent", "")
	project := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, project)
	commitReviewTarget(t, project)
	initializeOfflineProvidersForRoles(t, fixture.binary, project, partial, "zcode", "logic,security", bundle)
	population := readCostPopulationA{project: project}
	review := func(environment []string, exit int, arguments ...string) string {
		population.runs++
		return fixture.review(project, environment, exit, arguments...)
	}
	parents := make([]string, 5)
	for index := range parents {
		parents[index] = review(partial, 4, "review", "--head", "--roles", "logic,security")
	}
	success, _ := fixture.provider(providers, "success", "")
	for _, parent := range parents {
		population.composite = review(success, 0, "review", "--resume-run", parent)
	}
	head := gitText(t, project, "rev-parse", "HEAD")
	root := gitText(t, project, "rev-list", "--max-parents=0", "HEAD")
	targets := [][]string{{"--head"}, {"--commit", head}, {"--diff", "HEAD~1..HEAD"}, {"--commit", root}, {"--diff", "HEAD~1...HEAD"}, {"--head"}}
	for index := range 51 {
		arguments := append(append([]string{"review"}, targets[index%len(targets)]...), "--roles", "logic")
		population.committed = review(success, 0, arguments...)
	}
	mustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"stage\"\n"))
	runTestCommand(t, project, "git", "add", "review.go")
	for range 17 {
		review(success, 0, "review", "--stage", "--roles", "logic")
	}
	mustWriteTestFile(t, filepath.Join(project, "review.go"), []byte("package review\n\nconst state = \"workspace\"\n"))
	for range 17 {
		review(success, 0, "review", "--workspace", "--roles", "logic")
	}
	for range 5 {
		interruptQueuedReview(t, fixture.binary, project, success, 0, "--workspace")
		population.runs += 2
	}
	barrier := canonicalTestTempDir(t)
	held, _ := fixture.provider(providers, "success", barrier)
	for range 5 {
		population.running = killReviewAtBarrier(t, fixture.binary, project, held, barrier, "--workspace")
		population.runs++
	}
	blocked, _ := fixture.provider(providers, "exec-login-all", "")
	for range 10 {
		review(blocked, 4, "review", "--workspace", "--roles", "logic")
	}
	// The killed reviews' providers were released; give them time to exit.
	time.Sleep(2 * time.Second)
	return population
}

// readCostUUIDv7 builds a canonical UUIDv7 from a millisecond timestamp.
func readCostUUIDv7(milliseconds int64, sequence int) string {
	return fmt.Sprintf("%08x-%04x-7%03x-8%03x-%012x", milliseconds>>16, milliseconds&0xffff, sequence&0xfff, 0, sequence)
}

type readCostClock struct{ now time.Time }

func (clock readCostClock) Now() time.Time { return clock.now }

// addScalePoint writes count failed diagnostic-only runs, older than any
// review in the tree, through the production runtime-diagnostics writer.
func addScalePoint(t *testing.T, project string, count int) {
	t.Helper()
	root, err := ports.NewAnchoredRoot(filepath.Join(project, ".mulgae"))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for index := range count {
		started := base.Add(time.Duration(index) * time.Second)
		session, err := domain.ParseSessionID("s_" + readCostUUIDv7(started.UnixMilli(), 2*index))
		if err != nil {
			t.Fatal(err)
		}
		run, err := domain.ParseRunID("r_" + readCostUUIDv7(started.UnixMilli(), 2*index+1))
		if err != nil {
			t.Fatal(err)
		}
		request, err := ports.NewRuntimeDiagnosticOpenRequest(root, session, run, started)
		if err != nil {
			t.Fatal(err)
		}
		factory, err := filesystem.NewDiagnosticStoreFactory(filesystem.NewSecureWriter(), readCostClock{now: started})
		if err != nil {
			t.Fatal(err)
		}
		sink, err := factory.Open(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		status, err := ports.NewRuntimeDiagnosticRunStatus(ports.RuntimeDiagnosticRunStatusInput{
			SessionID: session, RunID: run, State: domain.RunFailed, StartedAt: started, UpdatedAt: started.Add(time.Second),
			CompletedAt: started.Add(time.Second), HasCompletedAt: true, SelectedRoles: []domain.Role{domain.RoleLogic},
			RolePathTotal: 1, RolePathFailed: 1, TerminalCause: domain.DiagnosticCauseProviderSpawnFailed,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.ReplaceRunStatus(context.Background(), status); err != nil {
			t.Fatal(err)
		}
	}
}

type readCostPoint struct {
	entries                                                       int
	committed, composite, running, first, cursor, hundred, filter readCostStats
}

func measurePopulation(t *testing.T, binary, label, project string, population readCostPopulationA, entries int) readCostPoint {
	t.Helper()
	list := []string{"runs", "list", "--project-root", project, "--output", "json"}
	page := runMulgaeBinaryWithEnv(t, binary, canonicalTestTempDir(t), runsPathOnly, append(list, "--limit", readCostListPage)...)
	envelope := decodeRuns(t, page)
	if envelope.Result.NextCursor == nil {
		t.Fatalf("%s: the first page has no cursor", label)
	}
	status := func(run string) []string {
		return []string{"status", "--run", run, "--project-root", project, "--output", "json"}
	}
	return readCostPoint{
		entries:   entries,
		committed: measureReadCost(t, binary, label+" status committed", 0, status(population.committed)...),
		// status of a live composite exits 10 at the candidate and at 44bf54a:
		// the v27 status schema rejects composite_attempts at the top level.
		// The read runs in full before output validation, so the cost stands.
		composite: measureReadCost(t, binary, label+" status live composite (exit 10)", 10, status(population.composite)...),
		running:   measureReadCost(t, binary, label+" status running", 0, status(population.running)...),
		first:     measureReadCost(t, binary, label+" runs list --limit 20", 0, append(list, "--limit", readCostListPage)...),
		cursor:    measureReadCost(t, binary, label+" runs list --limit 20 --cursor", 0, append(list, "--limit", readCostListPage, "--cursor", *envelope.Result.NextCursor)...),
		hundred:   measureReadCost(t, binary, label+" runs list --limit 100", 0, append(list, "--limit", "100")...),
		filter:    measureReadCost(t, binary, label+" runs list --context-ref (non-matching)", 0, append(list, "--limit", readCostListPage, "--context-ref", nonMatchingRef)...),
	}
}

// budgetCrossing extrapolates p95 child CPU linearly in enumerated entries
// from two points and returns the entry count at which it reaches budget.
func budgetCrossing(a, b readCostStats, entriesA, entriesB int, budget time.Duration) string {
	costA, costB := float64(a.cpuAt(0.95)), float64(b.cpuAt(0.95))
	if costA > float64(budget) {
		return fmt.Sprintf("over budget at N=%d", entriesA)
	}
	if costB <= costA {
		return "no growth measured"
	}
	slope := (costB - costA) / float64(entriesB-entriesA)
	return fmt.Sprintf("N≈%d", entriesA+int((float64(budget)-costA)/slope))
}

func TestReadCostMeasurement(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	fixture := runsFixture{t: t, source: source, binary: binary, native: integrationNativeHome(t, binary)}
	output := func(name string, arguments ...string) string {
		raw, err := exec.Command(name, arguments...).Output()
		if err != nil {
			return "unavailable"
		}
		return strings.TrimSpace(string(raw))
	}
	t.Logf("[context] processor %s, macOS %s, volume %s, samples %d after %d warm-ups",
		output("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"), output("/usr/bin/sw_vers", "-productVersion"),
		readCostVolume(t, canonicalTestTempDir(t)), readCostSamples, readCostWarmups)

	population := buildReadCostPopulationA(t, fixture)
	if population.runs != 120 {
		t.Fatalf("population A has %d reviews, want 120", population.runs)
	}
	artifacts := filepath.Join(population.project, ".mulgae")
	t.Logf("[context] population A: %d reviews, %d artifact bytes per row", population.runs, artifactBytes(t, artifacts)/int64(population.runs))
	t.Log("| invocation | rows | wall p50 ms | wall p95 ms | wall max ms | CPU p50 ms | CPU p95 ms |")
	t.Log("|---|---|---|---|---|---|---|")
	// The fixed per-process cost: a page of a Git project with no artifact root.
	empty := canonicalTestTempDir(t)
	initializeReviewGitRepository(t, empty)
	baseline := measureReadCost(t, binary, "baseline runs list (no .mulgae)", 0, "runs", "list", "--project-root", empty, "--output", "json")
	t.Logf("[result] fixed per-process CPU (baseline p50): %s ms", milliseconds(baseline.cpuAt(0.5)))
	readCostContext(t, "before A")
	pointA := measurePopulation(t, binary, "A", population.project, population, population.runs)
	readCostContext(t, "after A")
	addScalePoint(t, population.project, scalePointAdded)
	readCostContext(t, "before B")
	pointB := measurePopulation(t, binary, "B", population.project, population, population.runs+scalePointAdded)
	readCostContext(t, "after B")

	perRow := (pointA.hundred.cpuAt(0.5) - pointA.first.cpuAt(0.5)) / time.Duration(max(pointA.hundred.rows-pointA.first.rows, 1))
	perThousand := (pointB.first.cpuAt(0.5) - pointA.first.cpuAt(0.5)) * 1000 / scalePointAdded
	t.Logf("[result] per-row verified-read CPU (A, limit 100 minus limit 20, p50): %s ms", milliseconds(perRow))
	t.Logf("[result] enumeration CPU per 1,000 entries (B minus A, limit 20, p50): %s ms", milliseconds(perThousand))
	for _, check := range []struct {
		label  string
		a, b   readCostStats
		budget time.Duration
	}{
		{"status committed", pointA.committed, pointB.committed, statusBudget},
		{"status live composite", pointA.composite, pointB.composite, statusBudget},
		{"status running", pointA.running, pointB.running, statusBudget},
		{"runs list --limit 20", pointA.first, pointB.first, listBudget},
		{"runs list --limit 100", pointA.hundred, pointB.hundred, listBudget},
		{"runs list --context-ref (non-matching)", pointA.filter, pointB.filter, listBudget},
	} {
		t.Logf("[result] %s: p95 CPU A %s ms, B %s ms, budget %s ms, crossing %s", check.label,
			milliseconds(check.a.cpuAt(0.95)), milliseconds(check.b.cpuAt(0.95)), milliseconds(check.budget),
			budgetCrossing(check.a, check.b, pointA.entries, pointB.entries, check.budget))
	}

	measureLineagePopulation(t, binary)
}

// measureLineagePopulation times lineage-bearing reads on the composite-legacy-v1
// corpus case, first alone (C0) and then with 1,000 empty valid publication
// sessions (C). A status read scans every session per lineage hop; the
// source-free run's difference is the cost of one hop.
func measureLineagePopulation(t *testing.T, binary string) {
	t.Helper()
	corpus, err := historical.Load()
	if err != nil {
		t.Fatal(err)
	}
	root := canonicalTestTempDir(t)
	artifacts := filepath.Join(root, ".mulgae")
	if err := os.Mkdir(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	materialized := false
	for _, c := range corpus.Cases {
		if c.ID == "composite-legacy-v1" {
			if err := c.Materialize(artifacts); err != nil {
				t.Fatal(err)
			}
			materialized = true
		}
	}
	if !materialized {
		t.Fatal("corpus case composite-legacy-v1 is absent")
	}
	page := decodeRuns(t, runMulgaeBinaryWithEnv(t, binary, canonicalTestTempDir(t), runsPathOnly, "runs", "list", "--project-root", root, "--limit", "100", "--output", "json"))
	var lineage, plain []string
	for _, row := range page.Result.Runs {
		if row["parent_run_id"] != nil || row["run_type"] == "composite" {
			lineage = append(lineage, row["run_id"].(string))
		} else {
			plain = append(plain, row["run_id"].(string))
		}
	}
	if len(lineage) == 0 || len(plain) == 0 {
		t.Fatalf("composite-legacy-v1 rows: lineage %v, plain %v", lineage, plain)
	}
	measure := func(label string) map[string]readCostStats {
		results := map[string]readCostStats{}
		for _, run := range append(append([]string{}, lineage...), plain...) {
			results[run] = measureReadCost(t, binary, label+" status "+run, 0, "status", "--run", run, "--project-root", root, "--output", "json")
		}
		results["list"] = measureReadCost(t, binary, label+" runs list --limit 100", 0, "runs", "list", "--project-root", root, "--limit", "100", "--output", "json")
		return results
	}
	alone := measure("C0")
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for index := range lineageSessions {
		session := filepath.Join(artifacts, "s_"+readCostUUIDv7(base.Add(time.Duration(index)*time.Second).UnixMilli(), index))
		if err := os.Mkdir(session, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	scaled := measure("C")
	hop := scaled[plain[0]].cpuAt(0.5) - alone[plain[0]].cpuAt(0.5)
	t.Logf("[result] C per-hop session-scan CPU per 1,000 sessions (status of source-free %s, C minus C0, p50): %s ms", plain[0], milliseconds(hop))
	for _, run := range lineage {
		delta := scaled[run].cpuAt(0.5) - alone[run].cpuAt(0.5)
		hops := "n/a"
		if hop > 0 {
			hops = fmt.Sprintf("%.1f", float64(delta)/float64(hop))
		}
		t.Logf("[result] C status %s: p95 CPU %s ms; added by 1,000 sessions %s ms (≈%s hops)", run, milliseconds(scaled[run].cpuAt(0.95)), milliseconds(delta), hops)
	}
	list := scaled["list"]
	t.Logf("[result] C runs list --limit 100: %d rows, p95 wall %s ms, p95 CPU %s ms, added by 1,000 sessions %s ms (p50), per lineage-bearing row %s ms",
		list.rows, milliseconds(nearestRank(list.wall, 0.95)), milliseconds(list.cpuAt(0.95)),
		milliseconds(list.cpuAt(0.5)-alone["list"].cpuAt(0.5)), milliseconds(list.cpuAt(0.5)/time.Duration(max(list.rows, 1))))
	if nearestRank(list.wall, 0.95) > listBudget || list.cpuAt(0.95) > listBudget {
		t.Logf("[report-to-CO] C runs list p95 exceeds 600 ms: wall %s ms, CPU %s ms", milliseconds(nearestRank(list.wall, 0.95)), milliseconds(list.cpuAt(0.95)))
	}
}
