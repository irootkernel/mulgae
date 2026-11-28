package reviewrun

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// RunResultInput carries the typed terminal facts returned by a RunService.
type RunResultInput struct {
	SelectedRoles        []domain.Role
	SessionID            domain.SessionID
	RunID                domain.RunID
	ResumeParent         domain.RunID
	RunManifestURI       ports.SafeRelativePath
	ReviewArtifactURI    ports.SafeRelativePath
	TerminalExit         domain.OperationalExitDecision
	Coverage             domain.CoverageStatus
	TerminalFailures     []TerminalProviderFailure
	RoleReports          []RoleReportURI
	Binding              domain.ProjectBinding
	SourceIdentitySHA256 string
	Guarded              bool
}

// RunResult is the application result of committed review execution.
type RunResult struct{ input RunResultInput }

// NewRunResult freezes terminal facts. StartReviewRun verifies a service result
// before returning it to any transport.
func NewRunResult(input RunResultInput) RunResult {
	input.SelectedRoles = append([]domain.Role(nil), input.SelectedRoles...)
	input.TerminalFailures = append([]TerminalProviderFailure(nil), input.TerminalFailures...)
	input.RoleReports = append([]RoleReportURI(nil), input.RoleReports...)
	return RunResult{input: input}
}

func (result RunResult) SessionID() domain.SessionID           { return result.input.SessionID }
func (result RunResult) RunID() domain.RunID                   { return result.input.RunID }
func (result RunResult) RunManifestURI() string                { return result.input.RunManifestURI.String() }
func (result RunResult) ReviewArtifactURI() string             { return result.input.ReviewArtifactURI.String() }
func (result RunResult) ProjectBinding() domain.ProjectBinding { return result.input.Binding }
func (result RunResult) SourceIdentitySHA256() string          { return result.input.SourceIdentitySHA256 }
func (result RunResult) Guarded() bool                         { return result.input.Guarded }
func (result RunResult) ResumeParent() domain.RunID            { return result.input.ResumeParent }
func (result RunResult) TerminalExit() domain.OperationalExitDecision {
	return result.input.TerminalExit
}
func (result RunResult) CoverageStatus() domain.CoverageStatus { return result.input.Coverage }
func (result RunResult) RoleReportURIs() []RoleReportURI {
	return append([]RoleReportURI(nil), result.input.RoleReports...)
}
func (result RunResult) SelectedRoles() []domain.Role {
	return append([]domain.Role(nil), result.input.SelectedRoles...)
}

func (result RunResult) TerminalProviderFailures() []TerminalProviderFailure {
	return append([]TerminalProviderFailure(nil), result.input.TerminalFailures...)
}

func (result RunResult) Validate() error {
	_, sessionErr := domain.ParseSessionID(result.SessionID().String())
	_, runErr := domain.ParseRunID(result.RunID().String())
	if sessionErr != nil || runErr != nil ||
		!result.input.RunManifestURI.Valid() || !result.input.ReviewArtifactURI.Valid() ||
		strings.TrimSpace(result.RunManifestURI()) == "" || strings.TrimSpace(result.ReviewArtifactURI()) == "" ||
		strings.ContainsAny(result.RunManifestURI()+result.ReviewArtifactURI(), "\r\n") {
		return errors.New("invalid review result")
	}
	seen := make(map[string]bool, len(result.input.RoleReports))
	prefix := ".mulgae/" + result.SessionID().String() + "/" + result.RunID().String() + "/role-reports/"
	for _, report := range result.input.RoleReports {
		if !domain.Role(report.Role).Valid() || report.URI != prefix+report.Role+".md" {
			return errors.New("invalid review role report URI")
		}
		if seen[report.Role] {
			return errors.New("duplicate review role report URI")
		}
		seen[report.Role] = true
	}
	if err := validateCommittedExit(result.TerminalExit()); err != nil {
		return fmt.Errorf("invalid review terminal exit: %w", err)
	}
	coverage := result.CoverageStatus()
	if !coverage.Valid() || (coverage == domain.CoverageIncomplete) != (result.TerminalExit().Code() == domain.ExitIncompleteCoverage) {
		return errors.New("invalid review result coverage")
	}
	selected := make(map[domain.Role]bool, len(result.input.SelectedRoles))
	for _, role := range result.input.SelectedRoles {
		if !role.Valid() || selected[role] {
			return errors.New("invalid review result selected roles")
		}
		selected[role] = true
	}
	failed := make(map[domain.Role]bool, len(result.input.TerminalFailures))
	for _, failure := range result.input.TerminalFailures {
		if failed[failure.Role()] || len(selected) > 0 && !selected[failure.Role()] {
			return errors.New("invalid review result terminal failure role")
		}
		if failure.qualification.Valid() && (len(selected) == 0 || seen[string(failure.Role())] || coverage != domain.CoverageIncomplete) {
			return errors.New("invalid review result qualification block")
		}
		failed[failure.Role()] = true
		if err := failure.validate(); err != nil {
			return fmt.Errorf("invalid review terminal provider failure: %w", err)
		}
	}
	return nil
}

func validateCommittedExit(exit domain.OperationalExitDecision) error {
	reasons := exit.Reasons()
	if len(reasons) == 0 {
		return errors.New("committed terminal exit authority is missing")
	}
	input, err := domain.NewOperationalExitInput(reasons)
	if err != nil {
		return fmt.Errorf("committed terminal exit authority is invalid: %w", err)
	}
	reduced, err := domain.ReduceOperationalExit(input)
	if err != nil || reduced.Code() != exit.Code() {
		return errors.New("committed terminal exit authority is not reduced")
	}
	switch exit.Code() {
	case domain.ExitCommittedPass, domain.ExitCommittedCIRejected, domain.ExitIncompleteCoverage:
		return nil
	default:
		return fmt.Errorf("terminal exit %d is not a committed P2 outcome", exit.Code())
	}
}

func newRunResultFromLive(result Result) (RunResult, error) {
	sessionID, runID := result.SessionID().String(), result.RunID().String()
	final, snapshot := result.Final(), result.Snapshot()
	_, sessionErr := domain.ParseSessionID(sessionID)
	_, runErr := domain.ParseRunID(runID)
	if sessionErr != nil || runErr != nil || !final.Valid() || !snapshot.Valid() ||
		snapshot.Final().Identity() != final {
		return RunResult{}, errors.New("review run: incomplete P2 result")
	}
	prefix := sessionID + "/" + runID + "/"
	manifestPath, reviewPath := snapshot.Manifest().Path().String(), final.Path().String()
	if !strings.HasPrefix(manifestPath, prefix) || !strings.HasPrefix(reviewPath, prefix) {
		return RunResult{}, errors.New("review run: incoherent P2 result")
	}
	terminalExit := result.TerminalExit()
	if err := validateCommittedExit(terminalExit); err != nil {
		return RunResult{}, fmt.Errorf("review run: terminal exit: %w", err)
	}
	failures, err := result.TerminalProviderFailures()
	if err != nil {
		return RunResult{}, err
	}
	if len(result.compositeRoles) != 0 {
		manifestURI, err := ports.NewSafeRelativePath(".mulgae/" + manifestPath)
		if err != nil {
			return RunResult{}, err
		}
		reviewURI, err := ports.NewSafeRelativePath(".mulgae/" + reviewPath)
		if err != nil {
			return RunResult{}, err
		}
		return NewRunResult(RunResultInput{SelectedRoles: result.compositeRoles, SessionID: result.SessionID(), RunID: result.RunID(),
			ResumeParent:   result.resumeParent,
			RunManifestURI: manifestURI, ReviewArtifactURI: reviewURI, TerminalExit: terminalExit, Coverage: result.CoverageStatus(),
			TerminalFailures: failures, RoleReports: result.RoleReportURIs(), Binding: result.LiveProjectBinding(),
			SourceIdentitySHA256: result.SourceIdentitySHA256(), Guarded: result.Guarded()}), nil
	}
	successful := make(map[string]review.CoordinatorRoleSummary)
	for _, summary := range result.Coordinator().RoleSummaries() {
		if summary.Valid() {
			if len(summary.ReportMarkdown()) == 0 {
				return RunResult{}, errors.New("review run: successful role missing report")
			}
			successful[string(summary.Role())] = summary
			continue
		}
	}
	if len(successful)+len(failures) != len(result.Coordinator().RoleSummaries())+len(result.blocks) {
		return RunResult{}, errors.New("review run: incomplete terminal role attribution")
	}
	roleReportURIs, err := projectRoleReportURIsFromReviewRun(result, successful)
	if err != nil {
		return RunResult{}, err
	}
	manifestURI, err := ports.NewSafeRelativePath(".mulgae/" + manifestPath)
	if err != nil {
		return RunResult{}, err
	}
	reviewURI, err := ports.NewSafeRelativePath(".mulgae/" + reviewPath)
	if err != nil {
		return RunResult{}, err
	}
	return NewRunResult(RunResultInput{
		SessionID: result.SessionID(), RunID: result.RunID(),
		RunManifestURI: manifestURI, ReviewArtifactURI: reviewURI,
		TerminalExit: terminalExit, Coverage: result.CoverageStatus(),
		TerminalFailures: failures, RoleReports: roleReportURIs, SelectedRoles: result.selectedRoles,
		Binding: result.LiveProjectBinding(), SourceIdentitySHA256: result.SourceIdentitySHA256(),
		Guarded: result.Guarded(),
	}), nil
}

// projectRoleReportURIsFromReviewRun copies trusted role-report identities from
// reviewrun.Result. It may cross-check coordinator report bytes but must not
// derive paths from the committed manifest or live directories.
func projectRoleReportURIsFromReviewRun(
	result Result,
	successful map[string]review.CoordinatorRoleSummary,
) ([]RoleReportURI, error) {
	projected := result.RoleReportURIs()
	if len(successful) == 0 {
		if len(projected) != 0 {
			return nil, errors.New("review run: role report URIs present without successful roles")
		}
		return nil, nil
	}
	if len(projected) != len(successful) {
		return nil, errors.New("review run: role report URIs do not match successful roles")
	}
	uris := make([]RoleReportURI, 0, len(projected))
	seen := make(map[string]struct{}, len(projected))
	for _, report := range projected {
		summary, ok := successful[report.Role]
		if !ok {
			return nil, errors.New("review run: role report URI lacks successful role summary")
		}
		markdown := summary.ReportMarkdown()
		if report.ByteLength != len(markdown) || report.SHA256 != sha256HexDigest(markdown) {
			return nil, errors.New("review run: role report URI digest mismatch")
		}
		if _, duplicate := seen[report.Role]; duplicate {
			return nil, errors.New("review run: duplicate role report URI")
		}
		seen[report.Role] = struct{}{}
		uris = append(uris, report)
	}
	for role := range successful {
		if _, ok := seen[role]; !ok {
			return nil, errors.New("review run: successful role missing role report URI")
		}
	}
	return uris, nil
}

func sha256HexDigest(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}
