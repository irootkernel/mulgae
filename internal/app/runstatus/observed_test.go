package runstatus

import (
	"context"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// boundPublicationFake also serves the bound status read.
type boundPublicationFake struct {
	publicationFake
	boundReads int
	binding    *domain.ProjectBinding
}

func (fake *boundPublicationFake) ReadRunStatusBound(_ context.Context, _ ports.PublicationRun, binding *domain.ProjectBinding) (PublicationStatus, error) {
	fake.boundReads++
	fake.binding = binding
	status := fake.status
	status.PublicationReceipt = "sha256:observed"
	return status, fake.readErr
}

// TestReadObservedIsTheOnlyBoundPath shows that Read never makes the bound
// call, so native status and MCP keep their reads, and that ReadObserved passes
// the caller's binding, including none, to the bound read.
func TestReadObservedIsTheOnlyBoundPath(t *testing.T) {
	root, _ := ports.NewAnchoredRoot("/fixture/.mulgae")
	session, _ := domain.ParseSessionID("s_019f596a-cfe4-7c9c-b82e-7149158243ba")
	runID, _ := domain.ParseRunID("r_019f596a-cf80-7c67-b265-f37053d51ccf")
	run, _ := ports.NewPublicationRun(root, session, runID)
	binding, err := domain.ParseProjectBinding("sha256:" + "ab" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd")
	if err != nil {
		t.Fatal(err)
	}
	fake := &boundPublicationFake{publicationFake: publicationFake{run: run, status: PublicationStatus{PublicationState: domain.PublicationCommitted}}}
	native, err := New(fake, nil).Read(context.Background(), root, runID)
	if err != nil || fake.reads != 1 || fake.boundReads != 0 || native.Status.PublicationReceipt != "" {
		t.Fatalf("Read = %+v %v, reads %d/%d", native, err, fake.reads, fake.boundReads)
	}
	for _, observed := range []*domain.ProjectBinding{&binding, nil} {
		result, err := New(fake, nil).ReadObserved(context.Background(), root, runID, observed)
		if err != nil || fake.binding != observed || result.Status.PublicationReceipt != "sha256:observed" {
			t.Fatalf("ReadObserved(%v) = %+v %v", observed, result, err)
		}
	}
	if fake.reads != 1 || fake.boundReads != 2 {
		t.Fatalf("reads = %d native, %d bound", fake.reads, fake.boundReads)
	}
	// A query without the bound read keeps the native read when observing.
	plain := &publicationFake{run: run, status: PublicationStatus{PublicationState: domain.PublicationCommitted}}
	if _, err := New(plain, nil).ReadObserved(context.Background(), root, runID, &binding); err != nil || plain.reads != 1 {
		t.Fatalf("plain ReadObserved = %v, reads %d", err, plain.reads)
	}
}

func TestListRowContextRefsIsACopy(t *testing.T) {
	refs, err := domain.ParseContextRefs([]string{"aq:gul:task:t-1"})
	if err != nil {
		t.Fatal(err)
	}
	row := ListRow{contextRefs: refs}
	values := row.ContextRefs().RawValues()
	values[0] = "aq:gul:task:t-2"
	if got := row.ContextRefs().RawValues(); len(got) != 1 || got[0] != "aq:gul:task:t-1" {
		t.Fatalf("ContextRefs aliases the row: %d refs", len(got))
	}
	if values := (ListRow{}).ContextRefs().RawValues(); values == nil || len(values) != 0 {
		t.Fatalf("empty row refs = %d", len(values))
	}
}
