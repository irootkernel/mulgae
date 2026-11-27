package reviewrun

import (
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func assertRunResultFromLive(t *testing.T, result Result, noChange, incomplete bool) {
	t.Helper()
	projected, err := newRunResultFromLive(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := projected.Validate(); err != nil {
		t.Fatal(err)
	}
	if projected.SessionID() != result.SessionID() || projected.RunID() != result.RunID() ||
		projected.SourceIdentitySHA256() != result.SourceIdentitySHA256() || projected.ProjectBinding() != result.LiveProjectBinding() {
		t.Fatal("application result lost verified identity")
	}
	wantCoverage := domain.CoverageComplete
	if incomplete {
		wantCoverage = domain.CoverageIncomplete
	}
	if projected.CoverageStatus() != wantCoverage || projected.CoverageStatus() != result.CoverageStatus() ||
		(len(projected.TerminalProviderFailures()) != 0) != incomplete ||
		(len(projected.RoleReportURIs()) == 0) != noChange {
		t.Fatalf("coverage/report attribution: %s %+v %+v", projected.CoverageStatus(), projected.RoleReportURIs(), projected.TerminalProviderFailures())
	}
	wrongRun := result
	wrongRun.runID, _ = domain.ParseRunID("r_019f596a-cf80-7c67-b265-f37053d51ccf")
	if _, err := newRunResultFromLive(wrongRun); err == nil || !strings.Contains(err.Error(), "incoherent P2") {
		t.Fatalf("accepted misbound artifact paths: %v", err)
	}
	if noChange {
		return
	}
	for _, test := range []struct {
		name   string
		change func([]RoleReportURI) []RoleReportURI
	}{
		{"digest", func(reports []RoleReportURI) []RoleReportURI {
			reports[0].SHA256 = "sha256:" + strings.Repeat("0", 64)
			return reports
		}},
		{"length", func(reports []RoleReportURI) []RoleReportURI { reports[0].ByteLength++; return reports }},
		{"missing report", func(reports []RoleReportURI) []RoleReportURI { return reports[1:] }},
	} {
		t.Run(test.name, func(t *testing.T) {
			malformed := result
			malformed.roleReportURIs = test.change(result.RoleReportURIs())
			if _, err := newRunResultFromLive(malformed); err == nil {
				t.Fatal("accepted malformed report support")
			}
		})
	}
}

func TestRunResultRejectsNonCommittedExit(t *testing.T) {
	reason, err := domain.NewExitReason(domain.ExitCancelled, "request_cancelled")
	if err != nil {
		t.Fatal(err)
	}
	input, err := domain.NewOperationalExitInput([]domain.ExitReason{reason})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := domain.ReduceOperationalExit(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCommittedExit(decision); err == nil {
		t.Fatal("cancelled decision became a committed result")
	}
}

func TestRunResultValidateCoverageExitCoherence(t *testing.T) {
	const sessionID = "s_019f596a-cf80-7c67-b265-f37053d51ccf"
	const runID = "r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	session, _ := domain.ParseSessionID(sessionID)
	run, _ := domain.ParseRunID(runID)
	manifest, _ := ports.NewSafeRelativePath(".mulgae/" + sessionID + "/" + runID + "/manifest.json")
	final, _ := ports.NewSafeRelativePath(".mulgae/" + sessionID + "/" + runID + "/review_test.json")
	for _, tc := range []struct {
		name     string
		coverage domain.CoverageStatus
		exit     domain.OperationalExitCode
		reason   string
		valid    bool
	}{
		{"complete pass", domain.CoverageComplete, domain.ExitCommittedPass, "policy_evaluated", true},
		{"degraded CI rejection", domain.CoverageDegraded, domain.ExitCommittedCIRejected, "request_changes_threshold", true},
		{"incomplete", domain.CoverageIncomplete, domain.ExitIncompleteCoverage, "required_role_incomplete", true},
		{"unset", "", domain.ExitCommittedPass, "policy_evaluated", false},
		{"unknown", "unknown", domain.ExitCommittedPass, "policy_evaluated", false},
		{"incomplete coverage with pass", domain.CoverageIncomplete, domain.ExitCommittedPass, "policy_evaluated", false},
		{"incomplete exit with complete coverage", domain.CoverageComplete, domain.ExitIncompleteCoverage, "required_role_incomplete", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason, err := domain.NewExitReason(tc.exit, tc.reason)
			if err != nil {
				t.Fatal(err)
			}
			input, err := domain.NewOperationalExitInput([]domain.ExitReason{reason})
			if err != nil {
				t.Fatal(err)
			}
			exit, err := domain.ReduceOperationalExit(input)
			if err != nil {
				t.Fatal(err)
			}
			result := NewRunResult(RunResultInput{
				SessionID: session, RunID: run, RunManifestURI: manifest, ReviewArtifactURI: final,
				TerminalExit: exit, Coverage: tc.coverage,
			})
			if err := result.Validate(); (err == nil) != tc.valid {
				t.Fatalf("coverage %q and exit %d: %v", tc.coverage, tc.exit, err)
			}
		})
	}
}
