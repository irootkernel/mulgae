package ports

import (
	"errors"

	"github.com/irootkernel/mulgae/internal/domain"
)

// RunAnchors are the target anchors of one run. Nil members are unknown.
type RunAnchors struct {
	Scope     *string
	BaseOID   *string
	HeadOID   *string
	HeadState string
}

// Head states of the target anchors.
const (
	HeadStateResolved      = "resolved"
	HeadStateUnborn        = "unborn"
	HeadStateNotApplicable = "not_applicable"
	HeadStateUnknown       = "unknown"
)

// UnknownRunAnchors is the projection of a record without a verified live
// source: a captured-era run, a run before source admission, or runtime
// status v2 through v4.
func UnknownRunAnchors() RunAnchors { return RunAnchors{HeadState: HeadStateUnknown} }

// ProjectRunAnchors maps a verified live-source target to anchors. A stage run
// records admission HEAD as its base; the anchor reports it as head_oid
// context and leaves base_oid null.
func ProjectRunAnchors(target LiveSourceTarget) RunAnchors {
	scope := target.Selector().Scope()
	if !scope.Valid() {
		return UnknownRunAnchors()
	}
	name := string(scope)
	anchors := RunAnchors{Scope: &name, HeadState: HeadStateResolved}
	oid := func(id GitObjectID) *string {
		value := id.String()
		return &value
	}
	switch scope {
	case domain.LiveSourceWorkspace:
		anchors.HeadState = HeadStateNotApplicable
	case domain.LiveSourceStage:
		if target.EmptyBase() || !target.Base().Valid() {
			anchors.HeadState = HeadStateUnborn
		} else {
			anchors.HeadOID = oid(target.Base())
		}
	case domain.LiveSourceHead:
		anchors.HeadOID = oid(target.Head())
	case domain.LiveSourceCommit, domain.LiveSourceDiff:
		anchors.HeadOID = oid(target.Head())
		if !target.EmptyBase() && target.Base().Valid() {
			anchors.BaseOID = oid(target.Base())
		}
	}
	return anchors
}

// Valid reports whether anchors form one row of the target anchor table.
func (anchors RunAnchors) Valid() bool {
	for _, oid := range []*string{anchors.BaseOID, anchors.HeadOID} {
		if oid != nil {
			if _, err := ParseGitObjectID(*oid); err != nil {
				return false
			}
		}
	}
	if anchors.HeadState == HeadStateUnknown {
		return anchors.Scope == nil && anchors.BaseOID == nil && anchors.HeadOID == nil
	}
	if anchors.Scope == nil {
		return false
	}
	head := anchors.HeadOID != nil
	switch domain.LiveSourceScope(*anchors.Scope) {
	case domain.LiveSourceWorkspace:
		return anchors.HeadState == HeadStateNotApplicable && !head && anchors.BaseOID == nil
	case domain.LiveSourceStage:
		return anchors.BaseOID == nil && (anchors.HeadState == HeadStateResolved && head || anchors.HeadState == HeadStateUnborn && !head)
	case domain.LiveSourceHead:
		return anchors.HeadState == HeadStateResolved && head && anchors.BaseOID == nil
	case domain.LiveSourceCommit, domain.LiveSourceDiff:
		return anchors.HeadState == HeadStateResolved && head
	}
	return false
}

// Equal reports whether both anchors hold the same values.
func (anchors RunAnchors) Equal(other RunAnchors) bool {
	same := func(left, right *string) bool {
		return left == nil && right == nil || left != nil && right != nil && *left == *right
	}
	return anchors.HeadState == other.HeadState && same(anchors.Scope, other.Scope) && same(anchors.BaseOID, other.BaseOID) && same(anchors.HeadOID, other.HeadOID)
}

// RuntimeDiagnosticAdmission is what runtime run status v5 records at
// admission: the caller refs, a selective resume's parent, and the target
// anchors. It never changes after the run's first status write.
type RuntimeDiagnosticAdmission struct {
	ContextRefs domain.ConstrainedContextRefs
	ParentRunID *domain.RunID
	Anchors     RunAnchors
}

// UnknownRunAdmission is the admission of a run whose source was never
// admitted by this process: no refs, no parent, unknown anchors.
func UnknownRunAdmission() RuntimeDiagnosticAdmission {
	return RuntimeDiagnosticAdmission{Anchors: UnknownRunAnchors()}
}

// Validate checks every admission member.
func (admission RuntimeDiagnosticAdmission) Validate() error {
	if admission.ContextRefs.Len() > domain.ContextRefRecordLimit {
		return errors.New("runtime diagnostic admission: too many context refs")
	}
	for index := 0; index < admission.ContextRefs.Len(); index++ {
		if !admission.ContextRefs.At(index).Valid() {
			return errors.New("runtime diagnostic admission: invalid context ref")
		}
	}
	if admission.ParentRunID != nil {
		if _, err := domain.ParseRunID(admission.ParentRunID.String()); err != nil {
			return errors.New("runtime diagnostic admission: invalid parent run ID")
		}
	}
	if !admission.Anchors.Valid() {
		return errors.New("runtime diagnostic admission: invalid target anchors")
	}
	return nil
}

// Equal reports whether both admissions record the same facts.
func (admission RuntimeDiagnosticAdmission) Equal(other RuntimeDiagnosticAdmission) bool {
	if (admission.ParentRunID == nil) != (other.ParentRunID == nil) || admission.ParentRunID != nil && *admission.ParentRunID != *other.ParentRunID {
		return false
	}
	return admission.ContextRefs.Equal(other.ContextRefs) && admission.Anchors.Equal(other.Anchors)
}

// normalized maps the zero admission to the unknown admission.
func (admission RuntimeDiagnosticAdmission) normalized() RuntimeDiagnosticAdmission {
	if admission.Anchors.HeadState == "" && admission.Anchors.Scope == nil && admission.Anchors.BaseOID == nil && admission.Anchors.HeadOID == nil {
		admission.Anchors = UnknownRunAnchors()
	}
	return admission
}
