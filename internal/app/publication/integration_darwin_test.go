//go:build darwin && arm64

package publication

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	appquery "github.com/irootkernel/mulgae/internal/app/query"
	appreport "github.com/irootkernel/mulgae/internal/app/report"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type publicationIntegrationIDs struct{ reviewID domain.ReviewID }

func (ids publicationIntegrationIDs) NewReviewID(time.Time) (domain.ReviewID, error) {
	return ids.reviewID, nil
}

func TestIntegrationPublicationFilesystemQueryReportAndRecovery(t *testing.T) {
	ctx := context.Background()
	validator := mustSharedPublicationTestValidator(t)
	rootPath := filepath.Join(t.TempDir(), ".mulgae")
	if err := os.Mkdir(rootPath, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	clock := publicationServiceClock{now: publicationTestTime()}
	candidate := retainedLiveCandidate(t, true)
	if _, err := candidate.Build(ctx, validator, publicationTestReviewID(t), publicationTestTime(), 1); err != nil {
		t.Fatalf("real-schema candidate build: %v", err)
	}
	store, err := filesystem.NewPublicationStore(
		validator,
		clock,
		publicationIntegrationIDs{reviewID: publicationTestReviewID(t)},
		filesystem.NewSecureWriter(),
	)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := NewService(store, validator, clock, 8<<20)
	if err != nil {
		t.Fatal(err)
	}

	published, err := publisher.PublishLiveNext(ctx, root, PreparedLiveCandidate{candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if published.Decision().Authority() != domain.PublicationAuthorityP2 ||
		published.Decision().Status() != domain.PublicationCommitted ||
		published.Exit().Code() != domain.ExitCommittedCIRejected {
		t.Fatalf("published result = (%q, %q, %d)", published.Decision().Authority(), published.Decision().Status(), published.Exit().Code())
	}
	finalIdentity, ok := published.Final()
	if !ok {
		t.Fatal("published result omitted final identity")
	}
	run, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		t.Fatal(err)
	}

	queries, err := appquery.NewService(store, validator, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := queries.ResolveRun(ctx, root, candidate.RunID())
	if err != nil {
		t.Fatal(err)
	}
	if resolved != run {
		t.Fatalf("resolved run = %#v, want %#v", resolved, run)
	}
	status, err := queries.ReadRunStatus(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	if status.PublicationStatus() != domain.PublicationCommitted {
		t.Fatalf("status publication = %q", status.PublicationStatus())
	}
	statusFinal, ok := status.FinalPath()
	if !ok || statusFinal != finalIdentity.Path() {
		t.Fatal("committed status omitted the authoritative final path")
	}
	findings, err := queries.ListFindings(ctx, run, domain.SeverityLow)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].ID() != "F001" {
		t.Fatalf("findings = %#v", findings)
	}
	if got := findings[0].Evidence(); len(got) != 1 || got[0].TargetSHA256() != "" || got[0].SourceIdentitySHA256() != candidate.target.sha256 {
		t.Fatal("live finding lost its source selection identity or claimed captured content")
	}
	_, err = queries.RenderExcerpt(ctx, run, "F001", candidate.target.sha256)
	var selectorFailure *domain.Failure
	if !errors.As(err, &selectorFailure) || selectorFailure.Class() != domain.FailureConfiguration ||
		selectorFailure.Reason() != "target SHA-256 does not match the committed finding" {
		t.Fatalf("live excerpt selector failure = %v", err)
	}
	excerpt, err := queries.RenderExcerpt(ctx, run, "F001", "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(excerpt, []byte("reviewed line\n")) {
		t.Fatalf("excerpt = %q", excerpt)
	}
	reports, err := appreport.NewService(queries)
	if err != nil {
		t.Fatal(err)
	}
	report, err := reports.Render(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(report.Bytes(), []byte("F001")) || bytes.Contains(bytes.ToLower(report.Bytes()), []byte("organizational approval")) {
		t.Fatal("report does not agree with committed findings or implies approval")
	}

	snapshot, ok := published.Snapshot()
	if !ok {
		t.Fatal("published result omitted P2 snapshot")
	}
	immutable := []ports.SafeRelativePath{
		snapshot.Final().Identity().Path(),
		snapshot.Manifest().Path(),
	}
	before := readPublicationIntegrationFiles(t, rootPath, immutable)

	restartedStore, err := filesystem.NewPublicationStore(
		validator,
		clock,
		publicationIntegrationIDs{reviewID: publicationTestReviewID(t)},
		filesystem.NewSecureWriter(),
	)
	if err != nil {
		t.Fatal(err)
	}
	restartedPublisher, err := NewService(restartedStore, validator, clock, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	restartedQueries, err := appquery.NewService(restartedStore, validator, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	restartedReports, err := appreport.NewService(restartedQueries)
	if err != nil {
		t.Fatal(err)
	}

	recovered, err := restartedPublisher.Recover(ctx, run)
	if err != nil {
		t.Fatalf("recover error chain = %q", publicationIntegrationErrorChain(err))
	}
	if recovered.Decision().Authority() != domain.PublicationAuthorityP2 || recovered.Exit().Code() != domain.ExitCommittedCIRejected {
		t.Fatalf("recovered result = (%q, %d)", recovered.Decision().Authority(), recovered.Exit().Code())
	}
	assertPublicationIntegrationFilesEqual(t, rootPath, immutable, before)

	restartedResolved, err := restartedQueries.ResolveRun(ctx, root, candidate.RunID())
	if err != nil || restartedResolved != run {
		t.Fatalf("restarted resolve = (%#v, %v), want authoritative run", restartedResolved, err)
	}
	restartedStatus, err := restartedQueries.ReadRunStatus(ctx, run)
	if err != nil || restartedStatus.PublicationStatus() != domain.PublicationCommitted {
		t.Fatalf("restarted status = (%#v, %v), want committed", restartedStatus, err)
	}
	restartedFindings, err := restartedQueries.ListFindings(ctx, run, domain.SeverityLow)
	if err != nil || len(restartedFindings) != 1 || restartedFindings[0].ID() != "F001" {
		t.Fatalf("restarted findings = (%#v, %v)", restartedFindings, err)
	}
	restartedExcerpt, err := restartedQueries.RenderExcerpt(ctx, run, "F001", "")
	if err != nil || !bytes.Equal(restartedExcerpt, []byte("reviewed line\n")) {
		t.Fatalf("restarted excerpt = (%q, %v)", restartedExcerpt, err)
	}
	restartedReport, err := restartedReports.Render(ctx, run)
	if err != nil || !bytes.Contains(restartedReport.Bytes(), []byte("F001")) {
		t.Fatalf("restarted report = (%q, %v)", restartedReport.Bytes(), err)
	}
}

func TestIntegrationPublicationAcceptsTenMiBRoleReport(t *testing.T) {
	ctx := context.Background()
	validator := mustSharedPublicationTestValidator(t)
	rootPath := filepath.Join(t.TempDir(), ".mulgae")
	if err := os.Mkdir(rootPath, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := ports.NewAnchoredRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	candidate := retainedLiveCandidate(t, true)
	largeReport := bytes.Repeat([]byte("a"), 10<<20)
	candidate.roles[0].reportMarkdown = largeReport
	if !candidate.Valid() {
		t.Fatal("candidate with a 10 MiB role report is invalid")
	}
	clock := publicationServiceClock{now: publicationTestTime()}
	store, err := filesystem.NewPublicationStore(
		validator,
		clock,
		publicationIntegrationIDs{reviewID: publicationTestReviewID(t)},
		filesystem.NewSecureWriter(),
	)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := NewService(store, validator, clock, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.PublishLiveNext(ctx, root, PreparedLiveCandidate{candidate: candidate}); err != nil {
		t.Fatalf("Publish() rejected a 10 MiB role report: %v", err)
	}
	run, err := ports.NewPublicationRun(root, candidate.SessionID(), candidate.RunID())
	if err != nil {
		t.Fatal(err)
	}
	queries, err := appquery.NewService(store, validator, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	status, err := queries.ReadRunStatus(ctx, run)
	if err != nil {
		t.Fatalf("ReadRunStatus() rejected a 10 MiB role report: %v", err)
	}
	if len(status.RoleReportURIs()) == 0 {
		t.Fatal("published role report URI is absent")
	}
	review, err := queries.ReadCommitted(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	var logicReport appquery.RoleReport
	for _, report := range review.RoleReports() {
		if report.Role() == "logic" {
			logicReport = report
		}
	}
	if logicReport.ByteLength() != len(largeReport) {
		t.Fatal("committed role report lost its exact byte length")
	}
	content, err := queries.ReadCommittedRoleReport(ctx, run, logicReport)
	if err != nil || !bytes.Equal(content, largeReport) {
		t.Fatalf("large committed role report did not round-trip: %v", err)
	}
	tampered := append([]byte(nil), largeReport...)
	tampered[0] = 'b'
	reportPath := filepath.Join(rootPath, run.SessionID().String(), run.RunID().String(), filepath.FromSlash(logicReport.Path()))
	if err := os.WriteFile(reportPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	status, err = queries.ReadRunStatus(ctx, run)
	publicationServiceRequireFailureClass(t, err, domain.FailureArtifact)
	if len(status.RoleReportURIs()) != 0 {
		t.Fatal("tampered large report exposed a verified report URI")
	}
}

func readPublicationIntegrationFiles(t *testing.T, root string, paths []ports.SafeRelativePath) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path.String())))
		if err != nil {
			t.Fatal(err)
		}
		files[path.String()] = data
	}
	return files
}

func assertPublicationIntegrationFilesEqual(t *testing.T, root string, paths []ports.SafeRelativePath, want map[string][]byte) {
	t.Helper()
	for _, path := range paths {
		actual, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path.String())))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, want[path.String()]) {
			t.Fatalf("immutable publication member %q changed during recovery", path.String())
		}
	}
}

func publicationIntegrationErrorChain(err error) []string {
	var chain []string
	for err != nil {
		chain = append(chain, err.Error())
		err = errors.Unwrap(err)
	}
	return chain
}
