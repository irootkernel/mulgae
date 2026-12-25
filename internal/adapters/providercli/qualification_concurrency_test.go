package providercli

import (
	"context"
	"fmt"

	"sync"
	"sync/atomic"

	"time"

	"github.com/irootkernel/mulgae/internal/ports"
)

type barrierWorkspaceFactory struct {
	arrivals atomic.Int32
	release  chan struct{}
	once     sync.Once
	leases   chan *fixtureTestWorkspaceLease
	next     atomic.Int32
}

func (factory *barrierWorkspaceFactory) MaterializeQualificationLease(_ context.Context, request WorkspaceSnapshotRequest) (ports.QualificationWorkspaceLease, error) {
	if factory.arrivals.Add(1) == 2 {
		factory.once.Do(func() { close(factory.release) })
	} else {
		select {
		case <-factory.release:
		case <-time.After(10 * time.Second):
			factory.once.Do(func() { close(factory.release) })
			return nil, fmt.Errorf("second fixture materialization never started; acquisitions appear serialized")
		}
	}
	policyIdentity := request.PolicyIdentity()
	lease, err := ports.AcquireQualificationWorkspaceLease(context.Background(), func(_ context.Context, binding ports.QualificationWorkspaceTerminalBinding) (ports.QualificationWorkspaceLease, error) {
		index := int(factory.next.Add(1))
		identity, identityErr := ports.NewWorkspaceSnapshotIdentity(
			fmt.Sprintf("fixture-root-%d", index),
			fmt.Sprintf("snapshot-%032d", index),
			"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			policyIdentity, 1, 2, 3, 4,
		)
		if identityErr != nil {
			return nil, identityErr
		}
		acquired := &fixtureTestWorkspaceLease{identity: identity}
		drain, bindErr := binding.Bind(identity, acquired.drainTerminalEffects)
		if bindErr != nil {
			return nil, bindErr
		}
		acquired.terminalDrain = drain
		factory.leases <- acquired
		return acquired, nil
	})
	return lease, err
}
