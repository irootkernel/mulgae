package reviewrun

import (
	"slices"

	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type ResumeRequestInput struct {
	ParentRunID                                         string
	Preflight                                           bool
	Objective                                           *string
	ExpectedProjectBinding                              domain.ProjectBinding
	TargetSupplied, RolesSupplied, RequirementsSupplied bool
	ArtistBrief                                         *string
	ArtistGlobs                                         []string
	ArtistMode                                          *string
	// ContextRefs are the admitted explicit caller refs of the resume itself.
	ContextRefs domain.ConstrainedContextRefs
}

type resumeRequest struct {
	parent domain.RunID
	input  ResumeRequestInput
}

// NewResumeRequest freezes transport-admitted resume intent. The exact scope
// and roster are resolved only from a verified parent.
func NewResumeRequest(input ResumeRequestInput) (Request, error) {
	parent, err := domain.ParseRunID(input.ParentRunID)
	if err != nil {
		return Request{}, guardFailure(GuardError("resume_parent_id_invalid"))
	}
	if input.TargetSupplied || input.RolesSupplied || input.RequirementsSupplied {
		return Request{}, guardFailure(GuardError("resume_override_forbidden"))
	}
	if input.Objective != nil {
		if len(*input.Objective) == 0 || prompt.NewObjective([]byte(*input.Objective)).Lint().Err() != nil {
			return Request{}, guardFailure(GuardError("resume_objective_invalid"))
		}
	}
	if input.ArtistBrief != nil {
		if _, err := ports.NewSafeRelativePath(*input.ArtistBrief); err != nil {
			return Request{}, guardFailure(GuardError("resume_artist_brief_invalid"))
		}
	}
	if input.ArtistGlobs != nil && (len(input.ArtistGlobs) == 0 || len(input.ArtistGlobs) > 16) {
		return Request{}, guardFailure(GuardError("resume_artist_globs_invalid"))
	}
	for _, value := range input.ArtistGlobs {
		if _, err := compileLiveArtistGlob(value); err != nil {
			return Request{}, guardFailure(GuardError("resume_artist_globs_invalid"))
		}
	}
	if input.ArtistMode != nil && *input.ArtistMode != "automatic" && *input.ArtistMode != "explicit" {
		return Request{}, guardFailure(GuardError("resume_artist_mode_invalid"))
	}
	freeze := func(value *string) *string {
		if value == nil {
			return nil
		}
		copy := *value
		return &copy
	}
	input.Objective, input.ArtistBrief, input.ArtistMode = freeze(input.Objective), freeze(input.ArtistBrief), freeze(input.ArtistMode)
	input.ArtistGlobs = slices.Clone(input.ArtistGlobs)
	request := Request{resume: &resumeRequest{parent, input}, preflight: input.Preflight, expectedProjectBinding: input.ExpectedProjectBinding.String(), contextRefs: input.ContextRefs}
	if input.Objective != nil {
		request.objective, request.hasObjective = *input.Objective, true
	}
	return request, nil
}

func (request Request) ResumeParentRunID() (domain.RunID, bool) {
	if request.resume == nil {
		return domain.RunID{}, false
	}
	return request.resume.parent, true
}

// RejectResumeExecution runs before preparing or cleaning ordinary runtime
// resources. Selective recovery remains provider-free in this release.
func RejectResumeExecution(request Request) error {
	if request.resume != nil {
		return guardFailure(GuardError("resume_execution_unavailable"))
	}
	return nil
}
