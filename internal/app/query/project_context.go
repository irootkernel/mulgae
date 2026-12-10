package query

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// ProjectContext contains only public identity and implemented capabilities.
type ProjectContext struct {
	ProjectBinding string                   `json:"project_binding"`
	Capabilities   VerifiedReadCapabilities `json:"capabilities"`
}

// ProjectContextService has no configuration, provider, or publication ports.
type ProjectContextService struct{ observer ports.ProjectBindingObserver }

func NewProjectContextService(observer ports.ProjectBindingObserver) (*ProjectContextService, error) {
	if missingDependency(observer) {
		return nil, typedFailure("query.context", domain.FailureInternal, "project binding observer unavailable", nil)
	}
	return &ProjectContextService{observer: observer}, nil
}

// Open pins a server's startup anchors. The owner must close the lease at shutdown.
func (service *ProjectContextService) Open(ctx context.Context, root ports.AnchoredRoot) (ports.ProjectBindingLease, error) {
	if err := contextFailure(ctx, "query.context"); err != nil {
		return nil, err
	}
	lease, err := service.observer.ObserveProjectBinding(ctx, root)
	if err != nil {
		return nil, projectContextFailure(err)
	}
	return lease, nil
}

// Read independently observes the requested root, without retaining server state.
func (service *ProjectContextService) Read(ctx context.Context, root ports.AnchoredRoot) (result ProjectContext, err error) {
	lease, err := service.Open(ctx, root)
	if err != nil {
		return result, err
	}
	defer func() {
		if closeErr := lease.Close(); closeErr != nil {
			result = ProjectContext{}
			err = projectContextFailure(closeErr)
		}
	}()
	return service.ReadLease(ctx, lease)
}

// ReadLease fails closed when the startup anchors have moved or been replaced.
func (service *ProjectContextService) ReadLease(ctx context.Context, lease ports.ProjectBindingLease) (ProjectContext, error) {
	if err := contextFailure(ctx, "query.context"); err != nil {
		return ProjectContext{}, err
	}
	if missingDependency(lease) {
		return ProjectContext{}, projectContextFailure(nil)
	}
	if err := lease.Revalidate(ctx); err != nil {
		return ProjectContext{}, projectContextFailure(err)
	}
	observed := lease.Observation()
	binding, err := app.NewProjectBinding(observed.Root, observed.GitDirectory, observed.CommonDirectory, observed.RootIdentity, observed.GitIdentity, observed.CommonIdentity)
	if err != nil {
		return ProjectContext{}, projectContextFailure(err)
	}
	return ProjectContext{ProjectBinding: binding.String(), Capabilities: ImplementedReadCapabilities()}, nil
}

// ReadIdentity returns the root's project binding and project ref (interface
// set §7.3). A bound root takes both from one binding observation. A root
// without its own Git entry gets the ref of the enclosing worktree, found by
// in-process ancestor discovery, and a null binding; outside any worktree both
// are null. Any other binding failure is the context security failure. The
// native paths stay inside this package.
func (service *ProjectContextService) ReadIdentity(ctx context.Context, root ports.AnchoredRoot) (binding, projectRef *string, err error) {
	if err := contextFailure(ctx, "query.context"); err != nil {
		return nil, nil, err
	}
	lease, observeErr := service.observer.ObserveProjectBinding(ctx, root)
	if observeErr == nil {
		defer func() {
			if closeErr := lease.Close(); closeErr != nil && err == nil {
				binding, projectRef, err = nil, nil, projectContextFailure(closeErr)
			}
		}()
		read, err := service.ReadLease(ctx, lease)
		if err != nil {
			return nil, nil, err
		}
		ref := projectRefFromCommonDirectory(lease.Observation().CommonDirectory.String())
		return &read.ProjectBinding, &ref, nil
	}
	if ctx.Err() != nil {
		return nil, nil, projectContextFailure(errors.Join(observeErr, ctx.Err()))
	}
	identity, ok := service.observer.(ports.ProjectIdentityObserver)
	if !ok {
		return nil, nil, projectContextFailure(observeErr)
	}
	common, found, enclosingErr := identity.ObserveEnclosingCommonDirectory(ctx, root)
	if enclosingErr != nil {
		return nil, nil, projectContextFailure(errors.Join(observeErr, enclosingErr))
	}
	if !found {
		return nil, nil, nil
	}
	ref := projectRefFromCommonDirectory(common.String())
	return nil, &ref, nil
}

// projectRefFromCommonDirectory hashes the exact path bytes, with no added
// separator, newline, NUL, normalization, or case folding.
func projectRefFromCommonDirectory(commonDirectory string) string {
	sum := sha256.Sum256([]byte(commonDirectory))
	return "aq:git:repo:" + hex.EncodeToString(sum[:])
}

func projectContextFailure(cause error) error {
	class := domain.FailureSecurityPolicy
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		class = domain.FailureCancelled
	}
	return typedFailure("query.context", class, "project binding is unavailable or changed", cause)
}
