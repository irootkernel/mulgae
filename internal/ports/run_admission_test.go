package ports

import (
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/domain"
)

// TestRunAdmissionAnchorsAndValidation covers every target anchor row, the
// unknown admission before source admission, and the rejected values.
func TestRunAdmissionAnchorsAndValidation(t *testing.T) {
	oid := func(fill string) GitObjectID {
		value, err := ParseGitObjectID(strings.Repeat(fill, 40))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	text := func(value string) *string { return &value }
	target := func(scope domain.LiveSourceScope, value string, base, head GitObjectID, empty bool) LiveSourceTarget {
		selector, err := NewLiveSourceSelector(scope, value)
		if err != nil {
			t.Fatal(err)
		}
		result, err := NewLiveSourceTarget(selector, base, head, empty, nil)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	a, b := oid("a"), oid("b")
	for _, tc := range []struct {
		name   string
		target LiveSourceTarget
		want   RunAnchors
	}{
		{"workspace", target(domain.LiveSourceWorkspace, "", GitObjectID{}, GitObjectID{}, false), RunAnchors{Scope: text("workspace"), HeadState: HeadStateNotApplicable}},
		{"stage", target(domain.LiveSourceStage, "", a, GitObjectID{}, false), RunAnchors{Scope: text("stage"), HeadOID: text(a.String()), HeadState: HeadStateResolved}},
		{"stage-unborn", target(domain.LiveSourceStage, "", GitObjectID{}, GitObjectID{}, true), RunAnchors{Scope: text("stage"), HeadState: HeadStateUnborn}},
		{"head", target(domain.LiveSourceHead, "", GitObjectID{}, b, false), RunAnchors{Scope: text("head"), HeadOID: text(b.String()), HeadState: HeadStateResolved}},
		{"commit", target(domain.LiveSourceCommit, b.String(), a, b, false), RunAnchors{Scope: text("commit"), BaseOID: text(a.String()), HeadOID: text(b.String()), HeadState: HeadStateResolved}},
		{"commit-root", target(domain.LiveSourceCommit, b.String(), GitObjectID{}, b, true), RunAnchors{Scope: text("commit"), HeadOID: text(b.String()), HeadState: HeadStateResolved}},
		{"diff", target(domain.LiveSourceDiff, a.String()+".."+b.String(), a, b, false), RunAnchors{Scope: text("diff"), BaseOID: text(a.String()), HeadOID: text(b.String()), HeadState: HeadStateResolved}},
	} {
		got := ProjectRunAnchors(tc.target)
		if !got.Valid() || !got.Equal(tc.want) {
			t.Errorf("%s anchors = %+v, want %+v", tc.name, got, tc.want)
		}
		admission := RuntimeDiagnosticAdmission{Anchors: got}
		if err := admission.Validate(); err != nil {
			t.Errorf("%s admission rejected: %v", tc.name, err)
		}
	}
	unknown := UnknownRunAdmission()
	if err := unknown.Validate(); err != nil || unknown.ContextRefs.Len() != 0 || unknown.ParentRunID != nil || unknown.Anchors.HeadState != HeadStateUnknown {
		t.Fatalf("unknown admission = %+v, %v", unknown, err)
	}
	// The zero admission an older caller passes normalizes to unknown.
	root, err := NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session, _ := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	request, err := NewRuntimeDiagnosticOpenRequest(root, session, run, time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC))
	if err != nil || !request.Admission().Equal(unknown) {
		t.Fatalf("default open request admission = %+v, %v", request.Admission(), err)
	}
	refs, err := domain.ParseContextRefs([]string{"aq:test:ref:1"})
	if err != nil {
		t.Fatal(err)
	}
	parent, _ := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243bb")
	valid := RuntimeDiagnosticAdmission{ContextRefs: refs, ParentRunID: &parent, Anchors: ProjectRunAnchors(target(domain.LiveSourceHead, "", GitObjectID{}, b, false))}
	if _, err := NewRuntimeDiagnosticOpenRequestWithAdmission(root, session, run, time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC), valid); err != nil {
		t.Fatalf("valid admission rejected: %v", err)
	}
	var badParent domain.RunID
	for name, admission := range map[string]RuntimeDiagnosticAdmission{
		"invalid OID":        {Anchors: RunAnchors{Scope: text("head"), HeadOID: text("zz"), HeadState: HeadStateResolved}},
		"head state":         {Anchors: RunAnchors{Scope: text("head"), HeadOID: text(b.String()), HeadState: "detached"}},
		"workspace head":     {Anchors: RunAnchors{Scope: text("workspace"), HeadOID: text(b.String()), HeadState: HeadStateNotApplicable}},
		"stage base":         {Anchors: RunAnchors{Scope: text("stage"), BaseOID: text(a.String()), HeadOID: text(b.String()), HeadState: HeadStateResolved}},
		"unknown with scope": {Anchors: RunAnchors{Scope: text("head"), HeadState: HeadStateUnknown}},
		"scope":              {Anchors: RunAnchors{Scope: text("index"), HeadState: HeadStateResolved}},
		"parent":             {ParentRunID: &badParent, Anchors: UnknownRunAnchors()},
	} {
		if err := admission.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := NewRuntimeDiagnosticOpenRequestWithAdmission(root, session, run, time.Date(2026, time.July, 23, 6, 0, 0, 0, time.UTC), admission); err == nil {
			t.Errorf("%s open request accepted", name)
		}
	}
	if valid.Equal(unknown) || !valid.Equal(valid) {
		t.Fatal("admission equality is wrong")
	}
}
