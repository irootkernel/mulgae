//go:build darwin && arm64

package composition

import (
	"context"
	"errors"
	"fmt"
	"time"

	appheartbeat "github.com/irootkernel/mulgae/internal/app/heartbeat"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

type heartbeatComposer func(context.Context, ports.AnchoredRoot) (*productionRuntimeGraph, error)

type deferredHeartbeatService struct {
	compose heartbeatComposer
	clock   ports.Clock
}

func (service deferredHeartbeatService) ProbeProvider(ctx context.Context, root ports.AnchoredRoot, request appheartbeat.Request) (result appheartbeat.Result, err error) {
	if service.compose == nil {
		return appheartbeat.Result{}, fmt.Errorf("heartbeat composition unavailable")
	}
	graph, err := service.compose(ctx, root)
	if err != nil {
		if service.clock == nil {
			return appheartbeat.Result{}, err
		}
		return heartbeatBaseResult(service.clock.Now(), request), nil
	}
	defer func() {
		if cleanupErr := graph.cleanupRoots(); cleanupErr != nil {
			if result.SchemaVersion == "" {
				result = heartbeatBaseResult(graph.clock.Now(), request)
			}
			result.Status, result.ReasonCode = "execution_failure", "heartbeat_cleanup_failed"
			err = nil
		}
	}()
	return graph.probeHeartbeat(ctx, request)
}

func (graph *productionRuntimeGraph) probeHeartbeat(ctx context.Context, request appheartbeat.Request) (result appheartbeat.Result, err error) {
	result = heartbeatBaseResult(graph.clock.Now(), request)
	family := reviewrun.Family(request.ProviderID)
	qualified := graph.heartbeatQualified
	if qualified == nil {
		qualified = graph.qualified
	}
	if !family.Valid() || graph.fixtures == nil || qualified == nil || graph.candidates == nil {
		return appheartbeat.Result{}, fmt.Errorf("heartbeat graph unavailable")
	}
	seed, err := graph.fixtures.Acquire(ctx, domain.RoleLogic)
	if err != nil {
		return result, nil
	}
	defer func() {
		if _, cleanupErr := seed.DrainTerminal(context.Background()); cleanupErr != nil {
			result.Status, result.ReasonCode = "execution_failure", "heartbeat_cleanup_failed"
			err = nil
		}
	}()
	candidate, err := graph.candidates.newHeartbeatCandidate(ctx, seed.WorkspaceSnapshotIdentity(), family)
	if err != nil {
		return result, nil
	}
	qualifiedContext, err := graph.candidates.bindSyntheticQualifiedRunContext(ctx)
	if err != nil {
		return result, nil
	}
	run, err := qualified.NewQualifiedRun(qualifiedContext, []reviewrun.QualifiedRunCandidate{candidate})
	if err != nil {
		result.Attempted = heartbeatLiveAttempted(err)
		result.Status, result.ReasonCode = heartbeatFailure(err)
		if cleanupErr := drainRetainedHeartbeatOwners(ctx, err); cleanupErr != nil {
			result.Status, result.ReasonCode = "execution_failure", "heartbeat_cleanup_failed"
		}
		return result, nil
	}
	result.Attempted = true
	if cleanupErr := drainHeartbeatTerminal(ctx, run); cleanupErr != nil {
		result.Status, result.ReasonCode = "execution_failure", "heartbeat_cleanup_failed"
		return result, nil
	}
	result.Status, result.ReasonCode = "succeeded", "heartbeat_succeeded"
	return result, nil
}

type heartbeatTerminalDrainer interface {
	DrainTerminal(context.Context) (reviewrun.QualifiedRunTerminalReceipt, error)
}

func drainHeartbeatTerminal(ctx context.Context, drainer heartbeatTerminalDrainer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	receipt, err := drainer.DrainTerminal(drainCtx)
	if err != nil {
		return err
	}
	if !receipt.Drained() {
		return fmt.Errorf("heartbeat: terminal drain returned incomplete receipt")
	}
	return nil
}

func drainRetainedHeartbeatOwners(ctx context.Context, err error) error {
	var errs []error
	if owner, ok := reviewrun.CleanupOwnerFromError(err); ok {
		if cleanupErr := drainHeartbeatTerminal(ctx, owner); cleanupErr != nil {
			errs = append(errs, cleanupErr)
		}
	}
	if owner, ok := reviewrun.RunAuthorityFromError(err); ok {
		if cleanupErr := drainHeartbeatTerminal(ctx, owner); cleanupErr != nil {
			errs = append(errs, cleanupErr)
		}
	}
	return errors.Join(errs...)
}

func heartbeatLiveAttempted(err error) bool {
	var failure *domain.Failure
	if errors.As(err, &failure) && failure != nil && failure.Stage() == "reviewrun.qualification" && failure.Reason() == "provider version is incompatible" {
		return false
	}
	return true
}

func heartbeatBaseResult(checkedAt time.Time, request appheartbeat.Request) appheartbeat.Result {
	return appheartbeat.Result{
		SchemaVersion: appheartbeat.SchemaVersion, CheckedAt: checkedAt.UTC(), ProviderID: request.ProviderID,
		Status: "execution_failure", ReasonCode: "provider_execution_failed",
		AuthenticationMayOccur: true, NetworkMayOccur: true, CostMayOccur: true, RemoteLoggingMayOccur: true,
	}
}

func heartbeatFailure(err error) (string, string) {
	if reviewrun.IsAllBlockedQualification(err) {
		if _, required := reviewrun.ProviderLoginRequiredProvidersFromError(err); required {
			return "authentication_failure", "authentication_required"
		}
	}
	var failure *domain.Failure
	if errors.As(err, &failure) && failure != nil {
		switch failure.Class() {
		case domain.FailureAuthentication:
			return "authentication_failure", "authentication_required"
		case domain.FailureTimeout:
			return "timeout", "provider_timeout"
		case domain.FailureInvalidOutput:
			return "malformed_response", "heartbeat_response_malformed"
		case domain.FailureProviderUnavailable, domain.FailureQuota, domain.FailureRateLimit:
			return "provider_failure", "provider_failure"
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", "provider_timeout"
	}
	return "execution_failure", "provider_execution_failed"
}
