package review

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"

	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestCoordinatorScenarios(t *testing.T) {
	t.Run("distinct-providers-run-concurrently", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		entered := make(chan struct{}, len(assignments))
		release := make(chan struct{})
		var mu sync.Mutex
		active, maximum := 0, 0
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			mu.Lock()
			active++
			if active > maximum {
				maximum = active
			}
			mu.Unlock()
			entered <- struct{}{}
			<-release
			mu.Lock()
			active--
			mu.Unlock()
			return coordinatorSuccessOutcome(t, job)
		}}
		coordinator := coordinatorTestCoordinator(t, runtime, len(assignments), receipt)
		done := make(chan coordinatorTestExecution, 1)
		go func() {
			result, err := coordinator.Execute(context.Background(), coordinatorTestTarget(t), assignments, "", nil)
			done <- coordinatorTestExecution{result: result, err: err}
		}()
		for range assignments {
			<-entered
		}
		close(release)
		execution := <-done
		if execution.err != nil {
			t.Fatal(execution.err)
		}
		mu.Lock()
		gotMaximum := maximum
		mu.Unlock()
		if gotMaximum < 2 || execution.result.RunState() != domain.RunCompleted {
			t.Fatalf("maximum/run state = %d/%q, want concurrent completed execution", gotMaximum, execution.result.RunState())
		}
	})

	t.Run("repair-exhaustion-closes-the-role-on-its-own-provider", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		var sequenceMu sync.Mutex
		var sequence []string
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() != domain.RoleLogic {
				return coordinatorSuccessOutcome(t, job)
			}
			sequenceMu.Lock()
			sequence = append(sequence, job.Route().ProviderInstance()+"/"+string(job.Purpose()))
			sequenceMu.Unlock()
			return coordinatorConditionOutcome(t, job, AttemptConditionInvalidProviderOutput)
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
		logic := coordinatorRoleByRole(t, result, domain.RoleLogic)

		if len(logic.Attempts()) != 1 || len(logic.Attempts()[0].Invocations()) != 2 {
			t.Fatalf("logic summary did not repair in place: %#v", logic)
		}
		if logic.State() != domain.RoleTaskFailed {
			t.Fatalf("logic state = %q, want failed", logic.State())
		}
		attempt := logic.Attempts()[0]
		if attempt.FailureClass() != domain.FailureInvalidOutput ||
			attempt.ReasonCode() != string(AttemptConditionInvalidProviderOutput) {
			t.Fatalf("failed attempt lost terminal failure facts: %#v", attempt)
		}
		sequenceMu.Lock()
		gotSequence := append([]string(nil), sequence...)
		sequenceMu.Unlock()
		wantSequence := []string{"primary.logic/initial", "primary.logic/repair"}
		if !reflect.DeepEqual(gotSequence, wantSequence) {
			t.Fatalf("logic invocation order = %q, want %q", gotSequence, wantSequence)
		}

		for _, role := range domain.CoreRoleOrder() {
			if role == domain.RoleLogic {
				continue
			}
			if peer := coordinatorRoleByRole(t, result, role); peer.State() != domain.RoleTaskSucceeded {
				t.Fatalf("peer role %q = %q, want succeeded", role, peer.State())
			}
		}
		repairIndex := coordinatorTraceEventIndex(t, result, CoordinatorEventRepairQueued, domain.RoleLogic)
		closeIndex := coordinatorTraceEventIndex(t, result, CoordinatorEventWorkersCloseAuthorized, "")
		if repairIndex >= closeIndex {
			t.Fatalf("repair/close trace order = %d/%d", repairIndex, closeIndex)
		}
	})

	t.Run("repair-success-keeps-one-attempt", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() == domain.RoleLogic && job.Purpose() == domain.InvocationInitial {
				return coordinatorConditionOutcome(t, job, AttemptConditionInvalidEvidenceClaim)
			}
			return coordinatorSuccessOutcome(t, job)
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
		logic := coordinatorRoleByRole(t, result, domain.RoleLogic)
		if !logic.Repaired() || len(logic.Attempts()) != 1 {
			t.Fatalf("logic repair = repaired:%t attempts:%d", logic.Repaired(), len(logic.Attempts()))
		}
	})

	t.Run("decoded-planless-validation-failure-fails-closed-without-invariant", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		invocations := 0
		var invocationMu sync.Mutex
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() != domain.RoleLogic {
				return coordinatorSuccessOutcome(t, job)
			}
			invocationMu.Lock()
			invocations++
			invocationMu.Unlock()
			return coordinatorConditionOutcome(t, job, AttemptConditionSemanticContradiction)
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
		logic := coordinatorRoleByRole(t, result, domain.RoleLogic)
		if logic.State() != domain.RoleTaskFailed {
			t.Fatalf("decoded validation role = %#v", logic)
		}
		invocationMu.Lock()
		gotInvocations := invocations
		invocationMu.Unlock()

		if gotInvocations != 1 || len(logic.Attempts()) != 1 {
			t.Fatalf("logic invocations/attempts = %d/%d, want 1/1", gotInvocations, len(logic.Attempts()))
		}
		attempt := logic.Attempts()[0]
		if attempt.ReasonCode() != string(AttemptConditionSemanticContradiction) || attempt.FailureClass() != domain.FailureInvalidOutput {
			t.Fatalf("decoded validation classification = %#v", attempt)
		}
		if attempt.ReasonCode() == string(AttemptConditionInternalInvariant) {
			t.Fatalf("ordinary failure path reported internal invariant: %#v", attempt)
		}
	})

	t.Run("valid-request-changes-invokes-once", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		var callsMu sync.Mutex
		logicCalls := 0
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() != domain.RoleLogic {
				return coordinatorSuccessOutcome(t, job)
			}
			callsMu.Lock()
			logicCalls++
			callsMu.Unlock()
			return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
				severity:     domain.SeverityHigh,
				title:        "request changes",
				path:         "src/coordinator-request-changes.go",
				quote:        "request changes\n",
				targetBytes:  "request changes\n",
				availability: evidence.ImmutableTargetAvailable,
			})
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
		if result.ProviderUnusable() || result.Outcomes().ContentVerdict() != domain.ContentRequestChanges {
			t.Fatalf("provider blamed/content = %t/%q", result.ProviderUnusable(), result.Outcomes().ContentVerdict())
		}
		callsMu.Lock()
		gotLogicCalls := logicCalls
		callsMu.Unlock()
		if gotLogicCalls != 1 {
			t.Fatalf("valid request-changes logic invocations = %d, want 1", gotLogicCalls)
		}
	})

	t.Run("security-condition-dominates-provider-failure", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() == domain.RoleLogic {
				return coordinatorConditionOutcome(t, job, AttemptConditionProviderUnavailable)
			}
			if job.Role() == domain.RoleSecurity {
				return coordinatorConditionOutcome(t, job, AttemptConditionSecurityViolation)
			}
			return coordinatorSuccessOutcome(t, job)
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
		security := coordinatorRoleByRole(t, result, domain.RoleSecurity)
		if result.RunState() != domain.RunCancelled ||
			security.ReasonCode() != string(AttemptConditionSecurityViolation) {
			t.Fatalf("run/security reason = %q/%q", result.RunState(), security.ReasonCode())
		}
		for _, event := range result.Trace() {
			if event.Kind() == CoordinatorEventRepairQueued {
				t.Fatalf("global security cancellation queued follow-up work: %#v", event)
			}
		}
	})

	t.Run("user-cancel-kills-and-closes", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		started := make(chan struct{}, len(assignments))
		runtime := &coordinatorTestRuntime{invoke: func(ctx context.Context, job InvocationJob) AttemptOutcome {
			started <- struct{}{}
			<-ctx.Done()
			return coordinatorConditionOutcome(t, job, AttemptConditionCancelled)
		}}
		coordinator := coordinatorTestCoordinator(t, runtime, len(assignments), receipt)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan coordinatorTestExecution, 1)
		go func() {
			result, err := coordinator.Execute(ctx, coordinatorTestTarget(t), assignments, "", nil)
			done <- coordinatorTestExecution{result: result, err: err}
		}()
		for range assignments {
			<-started
		}
		cancel()
		execution := <-done
		if execution.err != nil {
			t.Fatal(execution.err)
		}
		if execution.result.RunState() != domain.RunCancelled {
			t.Fatalf("run state = %q, want %q", execution.result.RunState(), domain.RunCancelled)
		}
		for _, summary := range execution.result.RoleSummaries() {
			if summary.State() != domain.RoleTaskCancelled {
				t.Fatalf("role %q state = %q, want cancelled", summary.Role(), summary.State())
			}
		}
	})

	t.Run("timeout-closes-its-role-before-worker-shutdown", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() == domain.RoleLogic {
				return coordinatorConditionOutcome(t, job, AttemptConditionTimeout)
			}
			return coordinatorSuccessOutcome(t, job)
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
		logic := coordinatorRoleByRole(t, result, domain.RoleLogic)
		if logic.State() != domain.RoleTaskFailed || logic.FailureClass() != domain.FailureTimeout {
			t.Fatalf("timed-out role = state:%q class:%q", logic.State(), logic.FailureClass())
		}

		if logic.ProviderUnusable() {
			t.Fatal("a timeout was reported as an unusable provider")
		}
		terminalIndex := coordinatorTraceEventIndex(t, result, CoordinatorEventRoleTerminal, domain.RoleLogic)
		closeIndex := coordinatorTraceEventIndex(t, result, CoordinatorEventWorkersCloseAuthorized, "")
		if terminalIndex >= closeIndex {
			t.Fatalf("role closed after worker close authorization: %d/%d", terminalIndex, closeIndex)
		}
	})

	t.Run("random-completion-deterministic-aggregation", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		first := coordinatorRandomCompletionResult(t, assignments, receipt, domain.CoreRoleOrder())
		secondOrder := domain.CoreRoleOrder()
		for left, right := 0, len(secondOrder)-1; left < right; left, right = left+1, right-1 {
			secondOrder[left], secondOrder[right] = secondOrder[right], secondOrder[left]
		}
		second := coordinatorRandomCompletionResult(t, assignments, receipt, secondOrder)
		if !reflect.DeepEqual(first.Findings(), second.Findings()) ||
			!reflect.DeepEqual(first.Evidence(), second.Evidence()) ||
			!reflect.DeepEqual(first.RoleSummaries(), second.RoleSummaries()) ||
			first.Outcomes() != second.Outcomes() ||
			first.RunState() != second.RunState() {
			t.Fatal("aggregation changed with invocation completion order")
		}
		assertCoordinatorTraceFramingAndPerRoleEquivalence(t, first, second)
	})
}

func TestCoordinatorExecuteRunPreservesSuppliedRootIdentity(t *testing.T) {
	assignments, receipt := coordinatorTestPlan(t)
	now := time.Date(2026, 7, 23, 1, 2, 3, 0, time.UTC)
	identityIDs := &coordinatorTestIDs{}
	sessionID, err := identityIDs.NewSessionID(now)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := identityIDs.NewRunID(now)
	if err != nil {
		t.Fatal(err)
	}
	tasks := make([]domain.RoleTask, 0, len(assignments))
	for _, assignment := range assignments {
		task, taskErr := domain.NewRoleTask(assignment.Role(), assignment.Required(), assignment.PrimaryRoute().ProviderInstance())
		if taskErr != nil {
			t.Fatal(taskErr)
		}
		tasks = append(tasks, task)
	}
	_, root, err := domain.NewReviewSession(sessionID, now, runID, coordinatorTestTarget(t), tasks)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
		return coordinatorSuccessOutcome(t, job)
	}}
	result, err := coordinatorTestCoordinator(t, runtime, len(assignments), receipt).ExecuteRun(
		context.Background(), &root, assignments, domain.SeverityHigh, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.SessionID() != sessionID || result.RunID() != runID || root.ID() != runID || root.SessionID() != sessionID {
		t.Fatalf("root identity = %s/%s result=%s/%s", root.SessionID(), root.ID(), result.SessionID(), result.RunID())
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if len(runtime.jobs) != len(assignments) {
		t.Fatalf("job count = %d, want %d", len(runtime.jobs), len(assignments))
	}
	for _, job := range runtime.jobs {
		if job.SessionID() != sessionID || job.RunID() != runID {
			t.Fatalf("job identity = %s/%s, want %s/%s", job.SessionID(), job.RunID(), sessionID, runID)
		}
	}
}

func TestCoordinatorAdmissionFailureEndsWhenRunStartIsRecorded(t *testing.T) {
	assignments, receipt := coordinatorTestPlan(t)
	runtime := &preparationRuntime{
		prepare: func(context.Context, []InvocationJob) error {
			return errors.New("initial input unavailable")
		},
		invoke: func(job InvocationJob) AttemptOutcome {
			return coordinatorSuccessOutcome(t, job)
		},
	}
	coordinator := coordinatorTestCoordinator(t, runtime, len(assignments), receipt)

	_, err := coordinator.Execute(context.Background(), coordinatorTestTarget(t), assignments, domain.Severity("unknown"), nil)
	cause, admissionFailed := CoordinatorAdmissionFailureFromError(err)
	if !admissionFailed || cause == nil || !strings.Contains(cause.Error(), "invalid request-changes threshold") {
		t.Fatalf("pre-start error = (%v, %t), err=%v", cause, admissionFailed, err)
	}
	if strings.Contains(err.Error(), "invalid request-changes threshold") {
		t.Fatalf("admission error exposed causal detail: %q", err)
	}

	_, err = coordinator.Execute(context.Background(), coordinatorTestTarget(t), assignments, domain.SeverityHigh, nil)
	if err == nil || !strings.Contains(err.Error(), "initial input unavailable") {
		t.Fatalf("post-start error = %v", err)
	}
	if _, admissionFailed := CoordinatorAdmissionFailureFromError(err); admissionFailed {
		t.Fatalf("post-start error was marked as admission failure: %v", err)
	}
}

func TestCoordinatorAdmissionFailurePreservesCancellation(t *testing.T) {
	assignments, receipt := coordinatorTestPlan(t)
	runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
		return coordinatorSuccessOutcome(t, job)
	}}
	coordinator := coordinatorTestCoordinator(t, runtime, len(assignments), receipt)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := coordinator.Execute(ctx, coordinatorTestTarget(t), assignments, domain.SeverityHigh, nil)
	if _, admissionFailed := CoordinatorAdmissionFailureFromError(err); !admissionFailed || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled admission = %v", err)
	}
}

func TestCoordinatorDiagnosticsPersistProviderFailureBeforeRoleTerminal(t *testing.T) {
	for _, condition := range []AttemptCondition{
		AttemptConditionProviderUnavailable,
		AttemptConditionProviderSpawnFailed,
		AttemptConditionTimeout,
		AttemptConditionProviderTimeout,
		AttemptConditionAuthentication,
		AttemptConditionProviderPermissionDenied,
		AttemptConditionQuota,
		AttemptConditionRateLimit,
	} {
		t.Run(string(condition), func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				if job.Role() == domain.RoleLogic {
					return coordinatorConditionOutcome(t, job, condition)
				}
				return coordinatorSuccessOutcome(t, job)
			}}
			root, request := coordinatorDiagnosticRoot(t, assignments)
			base, err := binaryfixture.NewInMemoryRuntimeDiagnosticSink(request)
			if err != nil {
				t.Fatal(err)
			}
			diagnostics := &coordinatorDiagnosticSink{RuntimeDiagnosticSink: base}
			coordinator, err := NewCoordinatorWithRuntimeDiagnostics(
				coordinatorTestClock{now: request.StartedAt()}, &coordinatorTestIDs{}, runtime, len(assignments), receipt, diagnostics,
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := coordinator.ExecuteRun(context.Background(), &root, assignments, domain.SeverityHigh, nil); err != nil {
				t.Fatal(err)
			}
			want := []domain.RuntimeDiagnosticEventCode{
				domain.DiagnosticAttemptFailed,
				domain.DiagnosticRoleExhausted,
			}
			position := 0
			for _, event := range diagnostics.events {
				if position < len(want) && event == want[position] {
					position++
				}
			}
			if position != len(want) {
				t.Fatalf("%s diagnostic order = %v, missing suffix %v", condition, diagnostics.events, want[position:])
			}

			deterministic := condition != AttemptConditionProviderUnavailable &&
				condition != AttemptConditionRateLimit &&
				condition != AttemptConditionTimeout &&
				condition != AttemptConditionProviderTimeout
			quarantined := false
			for _, event := range diagnostics.events {
				quarantined = quarantined || event == domain.DiagnosticProviderQuarantined
			}
			if quarantined != deterministic {
				t.Fatalf("%s provider_quarantined = %t, want %t", condition, quarantined, deterministic)
			}
		})
	}
}

func TestCoordinatorProviderFailuresRemainTypedAndActionable(t *testing.T) {
	tests := []AttemptCondition{
		AttemptConditionProviderPermissionDenied,
		AttemptConditionAuthentication,
		AttemptConditionProviderSpawnFailed,
		AttemptConditionInvalidProviderOutput,
		AttemptConditionProviderTimeout,
		AttemptConditionCancelled,
		AttemptConditionConfigurationViolation,
	}
	for _, failureCondition := range tests {
		t.Run(string(failureCondition), func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			fallbackCalls := 0
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				if job.Role() != domain.RoleLogic {
					return coordinatorSuccessOutcome(t, job)
				}
				fallbackCalls++
				return coordinatorConditionOutcome(t, job, failureCondition)
			}}
			result := coordinatorTestExecute(t, assignments, receipt, runtime, 6)
			logic := coordinatorRoleByRole(t, result, domain.RoleLogic)
			if fallbackCalls == 0 || len(logic.Attempts()) != 1 {
				t.Fatalf("role execution = calls:%d summary:%#v", fallbackCalls, logic)
			}
			attempt := logic.Attempts()[0]
			if attempt.ReasonCode() == string(AttemptConditionInternalInvariant) || logic.ReasonCode() == string(AttemptConditionInternalInvariant) {
				t.Fatalf("ordinary provider failure collapsed to invariant: %#v", logic)
			}

			if failureCondition == AttemptConditionInvalidProviderOutput {
				if fallbackCalls != 2 {
					t.Fatalf("invalid output repair exhaustion = calls:%d", fallbackCalls)
				}
			} else if fallbackCalls != 1 {
				t.Fatalf("%q calls = %d, want 1", failureCondition, fallbackCalls)
			}
			if attempt.ReasonCode() != string(failureCondition) {
				t.Fatalf("failure reason = %q, want %q", attempt.ReasonCode(), failureCondition)
			}
		})
	}
}

func TestCoordinatorDiagnosticsPersistUnrepairableFailureBeforeRoleTerminal(t *testing.T) {
	for _, condition := range []AttemptCondition{
		AttemptConditionUnrepairableProviderOutput,
		AttemptConditionUnrepairableEvidence,
		AttemptConditionSemanticContradiction,
		AttemptConditionConfigurationViolation,
	} {
		t.Run(string(condition), func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				if job.Role() == domain.RoleLogic {
					return coordinatorConditionOutcome(t, job, condition)
				}
				return coordinatorSuccessOutcome(t, job)
			}}
			root, request := coordinatorDiagnosticRoot(t, assignments)
			base, err := binaryfixture.NewInMemoryRuntimeDiagnosticSink(request)
			if err != nil {
				t.Fatal(err)
			}
			diagnostics := &coordinatorDiagnosticSink{RuntimeDiagnosticSink: base}
			coordinator, err := NewCoordinatorWithRuntimeDiagnostics(
				coordinatorTestClock{now: request.StartedAt()}, &coordinatorTestIDs{}, runtime, len(assignments), receipt, diagnostics,
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := coordinator.ExecuteRun(context.Background(), &root, assignments, domain.SeverityHigh, nil); err != nil {
				t.Fatal(err)
			}
			failureIndex, terminalIndex, reductionIndex := -1, -1, -1
			for index, input := range diagnostics.inputs {
				switch input.Event {
				case domain.DiagnosticAttemptFailed:
					if input.Role == domain.RoleLogic && input.Failure == string(condition) && failureIndex < 0 {
						failureIndex = index
					}
				case domain.DiagnosticRoleExhausted:
					if input.Role == domain.RoleLogic && input.Failure == string(condition) && terminalIndex < 0 {
						terminalIndex = index
					}
				case domain.DiagnosticReductionStarted:
					if reductionIndex < 0 {
						reductionIndex = index
					}
				}
			}
			if failureIndex < 0 || terminalIndex <= failureIndex || reductionIndex <= terminalIndex {
				t.Fatalf("%s terminal diagnostic chronology = %#v", condition, diagnostics.inputs)
			}
		})
	}
}

func TestCoordinatorDiagnosticsReportRepairLifecycle(t *testing.T) {
	assignments, receipt := coordinatorTestPlan(t)
	runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
		if job.Role() == domain.RoleLogic && job.Purpose() == domain.InvocationInitial {
			return coordinatorConditionOutcome(t, job, AttemptConditionInvalidProviderOutput)
		}
		return coordinatorSuccessOutcome(t, job)
	}}
	root, request := coordinatorDiagnosticRoot(t, assignments)
	base, err := binaryfixture.NewInMemoryRuntimeDiagnosticSink(request)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics := &coordinatorDiagnosticSink{RuntimeDiagnosticSink: base}
	coordinator, err := NewCoordinatorWithRuntimeDiagnostics(
		coordinatorTestClock{now: request.StartedAt()}, &coordinatorTestIDs{}, runtime, len(assignments), receipt, diagnostics,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.ExecuteRun(context.Background(), &root, assignments, domain.SeverityHigh, nil); err != nil {
		t.Fatal(err)
	}
	want := []domain.RuntimeDiagnosticEventCode{
		domain.DiagnosticRepairScheduled,
		domain.DiagnosticRepairStarted,
		domain.DiagnosticRepairCompleted,
	}
	position := 0
	for _, event := range diagnostics.events {
		if position < len(want) && event == want[position] {
			position++
		}
	}
	if position != len(want) {
		t.Fatalf("repair diagnostic order = %v, missing %v", diagnostics.events, want[position:])
	}
}

func TestIntegrationCoordinatorSixDistinctProvidersEnterBarrier(t *testing.T) {
	assignments, receipt := coordinatorTestPlan(t)
	if len(assignments) != 6 {
		t.Fatalf("assignment count = %d, want 6", len(assignments))
	}
	entered := make(chan InvocationJob, len(assignments))
	release := make(chan struct{})
	runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
		entered <- job
		<-release
		return coordinatorSuccessOutcome(t, job)
	}}
	coordinator := coordinatorTestCoordinator(t, runtime, 6, receipt)
	done := make(chan coordinatorTestExecution, 1)
	go func() {
		result, err := coordinator.Execute(context.Background(), coordinatorTestTarget(t), assignments, "", nil)
		done <- coordinatorTestExecution{result: result, err: err}
	}()

	roles := make(map[domain.Role]struct{}, 6)
	providers := make(map[string]struct{}, 6)
	for range assignments {
		select {
		case job := <-entered:
			roles[job.Role()] = struct{}{}
			providers[job.Route().ProviderInstance()] = struct{}{}
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("six primary invocations did not all enter the barrier")
		}
	}
	if len(roles) != 6 || len(providers) != 6 {
		close(release)
		t.Fatalf("barrier entrants = roles:%d providers:%d, want 6/6", len(roles), len(providers))
	}
	close(release)
	execution := <-done
	if execution.err != nil || execution.result.RunState() != domain.RunCompleted {
		t.Fatalf("six-role execution = state:%q error:%v", execution.result.RunState(), execution.err)
	}
}

func TestIntegrationCoordinatorProviderFailureDoesNotSerializeOrCancelPeerInvocations(t *testing.T) {
	for _, condition := range []AttemptCondition{
		AttemptConditionLoginRequired,
		AttemptConditionAuthentication,
		AttemptConditionQuota,
		AttemptConditionRateLimit,
		AttemptConditionProviderUnavailable,
	} {
		t.Run(string(condition), func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			entered := make(chan InvocationJob, len(assignments))
			release := make(chan struct{})
			var mu sync.Mutex
			active, maximum := 0, 0
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				mu.Lock()
				active++
				if active > maximum {
					maximum = active
				}
				mu.Unlock()
				defer func() {
					mu.Lock()
					active--
					mu.Unlock()
				}()

				entered <- job
				<-release
				if job.Role() == domain.RoleLogic {
					return coordinatorConditionOutcome(t, job, condition)
				}
				return coordinatorSuccessOutcome(t, job)
			}}
			coordinator := coordinatorTestCoordinator(t, runtime, 6, receipt)
			done := make(chan coordinatorTestExecution, 1)
			go func() {
				result, err := coordinator.Execute(context.Background(), coordinatorTestTarget(t), assignments, "", nil)
				done <- coordinatorTestExecution{result: result, err: err}
			}()
			for range assignments {
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					close(release)
					t.Fatal("peer invocations did not all enter concurrently")
				}
			}
			close(release)
			mu.Lock()
			gotMaximum := maximum
			mu.Unlock()
			if gotMaximum != 6 {
				t.Fatalf("wave maximum concurrency = %d, want 6", gotMaximum)
			}

			execution := <-done
			if execution.err != nil {
				t.Fatal(execution.err)
			}
			logic := coordinatorRoleByRole(t, execution.result, domain.RoleLogic)
			if logic.State() != domain.RoleTaskFailed || logic.ReasonCode() != string(condition) {
				t.Fatalf("logic = state:%q reason:%q, want failed/%q", logic.State(), logic.ReasonCode(), condition)
			}

			for _, role := range execution.result.RoleSummaries() {
				if role.Role() == domain.RoleLogic {
					continue
				}
				if role.State() != domain.RoleTaskSucceeded {
					t.Fatalf("peer role %q was serialized or cancelled by a %q on another provider: %#v", role.Role(), condition, role)
				}
			}

			if execution.result.RunState() != domain.RunFailed {
				t.Fatalf("run state = %q, want failed", execution.result.RunState())
			}

			runtime.mu.Lock()
			invocations := len(runtime.jobs)
			runtime.mu.Unlock()
			wantInvocations := len(assignments)
			if condition == AttemptConditionProviderUnavailable {
				wantInvocations++
			}
			if invocations != wantInvocations {
				t.Fatalf("invocations = %d, want %d", invocations, wantInvocations)
			}
			wantProviderUnusable := condition != AttemptConditionProviderUnavailable && condition != AttemptConditionRateLimit
			if execution.result.ProviderUnusable() != wantProviderUnusable {
				t.Fatalf("%q provider unusable = %t", condition, execution.result.ProviderUnusable())
			}
		})
	}
}

func TestIntegrationCoordinatorEvidencePolicy(t *testing.T) {
	t.Run("verified high is accepted", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() != domain.RoleLogic {
				return coordinatorSuccessOutcome(t, job)
			}
			return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
				severity:     domain.SeverityHigh,
				title:        "verified high",
				path:         "src/coordinator-verified-high.go",
				quote:        "verified\n",
				targetBytes:  "verified\n",
				availability: evidence.ImmutableTargetAvailable,
			})
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, len(assignments))
		if len(result.Findings()) != 1 || result.Findings()[0].EvidenceState() != domain.EvidenceVerified ||
			len(result.Evidence()) != 1 || result.Evidence()[0].FindingID() != result.Findings()[0].ID() ||
			coordinatorRoleByRole(t, result, domain.RoleLogic).ProviderUnusable() {
			t.Fatalf("verified high result = findings:%#v evidence:%#v role:%#v",
				result.Findings(), result.Evidence(), coordinatorRoleByRole(t, result, domain.RoleLogic))
		}
	})

	for _, test := range []struct {
		name         string
		availability evidence.ImmutableTargetAvailability
		targetBytes  string
		quote        string
	}{
		{
			name:         "stale",
			availability: evidence.ImmutableTargetStale,
			quote:        "stale\n",
		},
		{
			name:         "quote mismatch",
			availability: evidence.ImmutableTargetAvailable,
			targetBytes:  "actual\n",
			quote:        "expected\n",
		},
		{
			name:         "unavailable",
			availability: evidence.ImmutableTargetUnavailable,
			quote:        "unavailable\n",
		},
	} {
		t.Run("required high "+test.name+" repairs then exhausts fallback", func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				if job.Role() != domain.RoleLogic {
					return coordinatorSuccessOutcome(t, job)
				}
				return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
					severity:     domain.SeverityHigh,
					title:        "unverified " + test.name,
					path:         "src/coordinator-" + test.name + ".go",
					quote:        test.quote,
					targetBytes:  test.targetBytes,
					availability: test.availability,
				})
			}}
			result := coordinatorTestExecute(t, assignments, receipt, runtime, len(assignments))
			logic := coordinatorRoleByRole(t, result, domain.RoleLogic)
			if !logic.Required() || logic.State() != domain.RoleTaskFailed ||
				logic.ReasonCode() != string(AttemptConditionInvalidEvidenceClaim) ||
				len(logic.Attempts()) != 1 || len(logic.Attempts()[0].Invocations()) != 2 ||
				len(result.Findings()) != 0 || len(result.Evidence()) != 0 {
				t.Fatalf("unaccepted high evidence result = role:%#v findings:%#v evidence:%#v",
					logic, result.Findings(), result.Evidence())
			}
		})
	}

	t.Run("default policy accepts unverified low with exact state", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() != domain.RoleLogic {
				return coordinatorSuccessOutcome(t, job)
			}
			return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
				severity:     domain.SeverityLow,
				title:        "unverified low",
				path:         "src/coordinator-unverified-low.go",
				quote:        "unavailable\n",
				availability: evidence.ImmutableTargetUnavailable,
			})
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, len(assignments))
		if len(result.Findings()) != 1 || result.Findings()[0].EvidenceState() != domain.EvidenceUnverified ||
			len(result.Evidence()) != 1 || result.Evidence()[0].FindingID() != result.Findings()[0].ID() ||
			result.Outcomes().CoverageStatus() != domain.CoverageDegraded ||
			result.Outcomes().CIDecision() != domain.CIFail ||
			!coordinatorRoleByRole(t, result, domain.RoleLogic).Degraded() {
			t.Fatalf("default low evidence result = findings:%#v evidence:%#v axes:%#v",
				result.Findings(), result.Evidence(), result.Outcomes())
		}
	})
	t.Run("optional unverified evidence degrades coverage", func(t *testing.T) {
		assignments, receipt := coordinatorTestPlan(t)
		runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
			if job.Role() != domain.RoleMaintainability {
				return coordinatorSuccessOutcome(t, job)
			}
			return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
				severity:     domain.SeverityLow,
				title:        "optional unverified low",
				path:         "src/coordinator-optional-unverified-low.go",
				quote:        "unavailable\n",
				availability: evidence.ImmutableTargetUnavailable,
			})
		}}
		result := coordinatorTestExecute(t, assignments, receipt, runtime, len(assignments))
		maintainability := coordinatorRoleByRole(t, result, domain.RoleMaintainability)
		if result.RunState() != domain.RunCompleted ||
			!maintainability.Valid() ||
			!maintainability.Degraded() ||
			result.Outcomes().CoverageStatus() != domain.CoverageDegraded ||
			result.Outcomes().CIDecision() != domain.CIFail {
			t.Fatalf("optional unverified evidence = run:%q role:%#v axes:%#v",
				result.RunState(), maintainability, result.Outcomes())
		}
	})

	for _, severity := range []domain.Severity{domain.SeverityMedium, domain.SeverityLow} {
		t.Run("custom policy requires "+string(severity), func(t *testing.T) {
			assignments, receipt := coordinatorTestPlan(t)
			policy, err := NewEvidencePolicy([]domain.Severity{
				domain.SeverityLow,
				domain.SeverityMedium,
				domain.SeverityHigh,
				domain.SeverityCritical,
				domain.SeverityBlocker,
			})
			if err != nil {
				t.Fatal(err)
			}
			runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
				if job.Role() != domain.RoleLogic {
					return coordinatorSuccessOutcome(t, job)
				}
				return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
					severity:     severity,
					title:        "custom " + string(severity),
					path:         "src/coordinator-custom-" + string(severity) + ".go",
					quote:        "unavailable\n",
					availability: evidence.ImmutableTargetUnavailable,
				})
			}}
			coordinator, err := NewCoordinatorWithEvidencePolicy(
				coordinatorTestClock{now: time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)},
				&coordinatorTestIDs{},
				runtime,
				len(assignments),
				receipt,
				policy,
			)
			if err != nil {
				t.Fatal(err)
			}
			policy.required[0] = domain.SeverityInfo
			result, err := coordinator.Execute(
				context.Background(),
				coordinatorTestTarget(t),
				assignments,
				"",
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			logic := coordinatorRoleByRole(t, result, domain.RoleLogic)
			if logic.State() != domain.RoleTaskFailed || logic.ReasonCode() != string(AttemptConditionInvalidEvidenceClaim) ||
				len(logic.Attempts()) != 1 || len(logic.Attempts()[0].Invocations()) != 2 ||
				len(result.Findings()) != 0 || len(result.Evidence()) != 0 {
				t.Fatalf("custom policy result = role:%#v findings:%#v evidence:%#v",
					logic, result.Findings(), result.Evidence())
			}
		})
	}
}

type coordinatorTestExecution struct {
	result CoordinatorResult
	err    error
}

type coordinatorTestClock struct{ now time.Time }

func (clock coordinatorTestClock) Now() time.Time { return clock.now }

type coordinatorTestIDs struct {
	mu   sync.Mutex
	next uint64
}

func (ids *coordinatorTestIDs) newRaw() string {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.next++
	return fmt.Sprintf("00000000-0000-7000-8000-%012x", ids.next)
}

func (ids *coordinatorTestIDs) NewSessionID(time.Time) (domain.SessionID, error) {
	return domain.ParseSessionID("s_" + ids.newRaw())
}

func (ids *coordinatorTestIDs) NewRunID(time.Time) (domain.RunID, error) {
	return domain.ParseRunID("r_" + ids.newRaw())
}

func (ids *coordinatorTestIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.ParseAttemptID("a_" + ids.newRaw())
}

type coordinatorFailingAttemptIDs struct {
	base coordinatorTestIDs
}

func (ids *coordinatorFailingAttemptIDs) NewSessionID(now time.Time) (domain.SessionID, error) {
	return ids.base.NewSessionID(now)
}

func (ids *coordinatorFailingAttemptIDs) NewRunID(now time.Time) (domain.RunID, error) {
	return ids.base.NewRunID(now)
}

func (*coordinatorFailingAttemptIDs) NewAttemptID(time.Time) (domain.AttemptID, error) {
	return domain.AttemptID{}, errors.New("attempt identity unavailable")
}

type coordinatorCountingIDs struct {
	base  coordinatorTestIDs
	mu    sync.Mutex
	calls int
}

func (ids *coordinatorCountingIDs) recordCall() {
	ids.mu.Lock()
	ids.calls++
	ids.mu.Unlock()
}

func (ids *coordinatorCountingIDs) Calls() int {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	return ids.calls
}

func (ids *coordinatorCountingIDs) NewSessionID(now time.Time) (domain.SessionID, error) {
	ids.recordCall()
	return ids.base.NewSessionID(now)
}

func (ids *coordinatorCountingIDs) NewRunID(now time.Time) (domain.RunID, error) {
	ids.recordCall()
	return ids.base.NewRunID(now)
}

func (ids *coordinatorCountingIDs) NewAttemptID(now time.Time) (domain.AttemptID, error) {
	ids.recordCall()
	return ids.base.NewAttemptID(now)
}

type coordinatorTestRuntime struct {
	mu     sync.Mutex
	jobs   []InvocationJob
	invoke func(context.Context, InvocationJob) AttemptOutcome
}

type coordinatorDiagnosticSink struct {
	ports.RuntimeDiagnosticSink
	events                 []domain.RuntimeDiagnosticEventCode
	inputs                 []domain.RuntimeDiagnosticEventInput
	statuses               []ports.RuntimeDiagnosticAttemptStatus
	failOn                 domain.RuntimeDiagnosticEventCode
	onEmit                 func(domain.RuntimeDiagnosticEventInput)
	onReplaceAttemptStatus func(ports.RuntimeDiagnosticAttemptStatus)
}

func (sink *coordinatorDiagnosticSink) Emit(ctx context.Context, draft domain.RuntimeDiagnosticEventDraft) (domain.RuntimeDiagnosticEvent, error) {
	input := draft.Input()
	code := input.Event
	sink.events = append(sink.events, code)
	sink.inputs = append(sink.inputs, input)
	if sink.onEmit != nil {
		sink.onEmit(input)
	}
	if code == sink.failOn {
		return domain.RuntimeDiagnosticEvent{}, errors.New("injected diagnostic failure")
	}
	return sink.RuntimeDiagnosticSink.Emit(ctx, draft)
}

func (sink *coordinatorDiagnosticSink) ReplaceAttemptStatus(ctx context.Context, status ports.RuntimeDiagnosticAttemptStatus) error {
	sink.statuses = append(sink.statuses, status)
	if sink.onReplaceAttemptStatus != nil {
		sink.onReplaceAttemptStatus(status)
	}
	return sink.RuntimeDiagnosticSink.ReplaceAttemptStatus(ctx, status)
}

func coordinatorDiagnosticRoot(t *testing.T, assignments []Assignment) (domain.Run, ports.RuntimeDiagnosticOpenRequest) {
	t.Helper()
	now := time.Date(2026, 7, 23, 2, 3, 4, 0, time.UTC)
	ids := &coordinatorTestIDs{}
	sessionID, err := ids.NewSessionID(now)
	if err != nil {
		t.Fatal(err)
	}
	runID, err := ids.NewRunID(now)
	if err != nil {
		t.Fatal(err)
	}
	tasks := make([]domain.RoleTask, 0, len(assignments))
	for _, assignment := range assignments {
		task, taskErr := domain.NewRoleTask(assignment.Role(), assignment.Required(), assignment.PrimaryRoute().ProviderInstance())
		if taskErr != nil {
			t.Fatal(taskErr)
		}
		tasks = append(tasks, task)
	}
	_, root, err := domain.NewReviewSession(sessionID, now, runID, coordinatorTestTarget(t), tasks)
	if err != nil {
		t.Fatal(err)
	}
	anchored, err := ports.NewAnchoredRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	request, err := ports.NewRuntimeDiagnosticOpenRequest(anchored, sessionID, runID, now)
	if err != nil {
		t.Fatal(err)
	}
	return root, request
}

func (runtime *coordinatorTestRuntime) Invoke(ctx context.Context, job InvocationJob) AttemptOutcome {
	runtime.mu.Lock()
	runtime.jobs = append(runtime.jobs, job)
	runtime.mu.Unlock()
	return runtime.invoke(ctx, job)
}

type coordinatorManualDeadlineContext struct {
	context.Context

	done chan struct{}
	once sync.Once
	mu   sync.RWMutex
	err  error
}

func (ctx *coordinatorManualDeadlineContext) Done() <-chan struct{} {
	return ctx.done
}

func (ctx *coordinatorManualDeadlineContext) Err() error {
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	return ctx.err
}

func (ctx *coordinatorManualDeadlineContext) expire() {
	ctx.once.Do(func() {
		ctx.mu.Lock()
		ctx.err = context.DeadlineExceeded
		close(ctx.done)
		ctx.mu.Unlock()
	})
}

func coordinatorTestPlan(t *testing.T) ([]Assignment, RunBudgetReceipt) {
	t.Helper()
	return coordinatorTestPlanInNamespace(t, "")
}

func coordinatorTestPlanInNamespace(
	t *testing.T,
	namespace string,
) ([]Assignment, RunBudgetReceipt) {
	t.Helper()
	assignments := make([]Assignment, 0, len(domain.CoreRoleOrder()))
	budgets := make([]RoleBudget, 0, len(domain.CoreRoleOrder()))
	limits, err := NewInvocationLimits(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range domain.CoreRoleOrder() {
		primary := coordinatorTestRoute(t, namespace+"primary."+string(role))
		primaryBudget, err := NewRouteBudget(primary, limits)
		if err != nil {
			t.Fatal(err)
		}
		assignment, err := NewScheduledAssignment(role, false, primary)
		if err != nil {
			t.Fatal(err)
		}
		roleBudget, err := NewRoleBudget(role, primaryBudget)
		if err != nil {
			t.Fatal(err)
		}
		assignments = append(assignments, assignment)
		budgets = append(budgets, roleBudget)
	}
	receipt, err := PreflightRunBudgetWithCapacity(budgets, DefaultHarnessCeilings(), len(assignments))
	if err != nil {
		t.Fatal(err)
	}
	return assignments, receipt
}

func coordinatorTestRoute(t *testing.T, provider string) ports.ProviderRoute {
	t.Helper()
	route, err := ports.NewProviderRoute(provider)
	if err != nil {
		t.Fatal(err)
	}
	return route
}

const coordinatorTestTargetSHA256 = "1111111111111111111111111111111111111111111111111111111111111111"

func coordinatorTestTarget(t *testing.T) domain.TargetIdentity {
	t.Helper()
	target, err := domain.NewTargetIdentity(domain.TargetIdentityInput{
		Kind:   domain.TargetStdin,
		SHA256: coordinatorTestTargetSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func coordinatorTestCoordinator(t *testing.T, runtime InvocationRuntime, maxActive int, receipt RunBudgetReceipt) *Coordinator {
	t.Helper()
	capacityReceipt, err := PreflightRunBudgetWithCapacity(receipt.RoleBudgets(), receipt.Ceilings(), maxActive)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(
		coordinatorTestClock{now: time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC)},
		&coordinatorTestIDs{},
		runtime,
		maxActive,
		capacityReceipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	return coordinator
}

func coordinatorTestExecute(
	t *testing.T,
	assignments []Assignment,
	receipt RunBudgetReceipt,
	runtime InvocationRuntime,
	maxActive int,
) CoordinatorResult {
	t.Helper()
	result, err := coordinatorTestCoordinator(t, runtime, maxActive, receipt).Execute(
		context.Background(), coordinatorTestTarget(t), assignments, "", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func coordinatorSuccessOutcome(_ *testing.T, job InvocationJob) AttemptOutcome {
	output, err := NewValidatedRoleOutput(
		job.Role(),
		job.Route().ProviderInstance(),
		job.Target(),
		nil,
		"complete",
		nil,
	)
	if err != nil {
		return coordinatorInternalInvariantOutcome(job)
	}
	validation := domain.ValidationValid
	if job.Purpose() == domain.InvocationRepair {
		validation = domain.ValidationRepairedValid
	}
	if err := output.bindExtractionStates(domain.ParseValid, validation); err != nil {
		return coordinatorInternalInvariantOutcome(job)
	}
	return coordinatorOutputOutcome(job, output)
}

type coordinatorEvidenceFixtureInput struct {
	severity     domain.Severity
	title        string
	path         string
	lineStart    int
	lineEnd      int
	quote        string
	targetSHA256 string
	targetBytes  string
	availability evidence.ImmutableTargetAvailability
}

func coordinatorEvidenceOutcome(job InvocationJob, input coordinatorEvidenceFixtureInput) AttemptOutcome {
	review, groups, err := coordinatorVerifiedEvidenceFixture(
		job.Role(),
		job.Route().ProviderInstance(),
		input,
	)
	if err != nil {
		return coordinatorInternalInvariantOutcome(job)
	}
	output, err := NewEvidenceValidatedRoleOutput(
		job.Role(),
		job.Route().ProviderInstance(),
		job.Target(),
		review.Findings(),
		review.Completeness(),
		review.Limitations(),
		groups,
	)
	if err != nil {
		return coordinatorInternalInvariantOutcome(job)
	}
	return coordinatorOutputOutcome(job, output)
}

func coordinatorVerifiedEvidenceFixture(
	role domain.Role,
	provider string,
	input coordinatorEvidenceFixtureInput,
) (validation.ValidatedReview, []VerifiedFindingEvidence, error) {
	if input.lineStart == 0 {
		input.lineStart = 1
	}
	if input.lineEnd == 0 {
		input.lineEnd = input.lineStart
	}
	if input.targetSHA256 == "" {
		input.targetSHA256 = coordinatorTestTargetSHA256
	}
	if input.availability == "" {
		input.availability = evidence.ImmutableTargetAvailable
	}

	schemaID, err := ports.ParseAssetID(validation.ProviderReviewSchemaID)
	if err != nil {
		return validation.ValidatedReview{}, nil, err
	}
	validator, err := validation.NewReviewValidator(bridgeSchemaValidator{}, schemaID)
	if err != nil {
		return validation.ValidatedReview{}, nil, err
	}
	raw := fmt.Sprintf(
		`{"schema_version":"mulgae-provider-review-output.v1","summary":"Coordinator evidence fixture.","completeness":"complete","limitations":[],"findings":[{"severity":%q,"title":%q,"description":"Coordinator evidence fixture description.","evidence":[{"current":{"path":%q,"side":"base","line_start":%d,"line_end":%d,"quote":%q}}],"recommendation":"Retain coordinator evidence proof.","confidence":"high"}]}`,
		string(input.severity),
		input.title,
		input.path,
		input.lineStart,
		input.lineEnd,
		input.quote,
	)
	review, repair, err := validator.Validate(context.Background(), []byte(raw), validation.ReviewValidationScope{
		TargetSHA256:     input.targetSHA256,
		Role:             role,
		ProviderInstance: provider,
	})
	if err != nil {
		return validation.ValidatedReview{}, nil, err
	}
	if repair != nil {
		return validation.ValidatedReview{}, nil, fmt.Errorf("unexpected repair plan")
	}
	verifier, err := evidence.NewVerifier(&bridgeImmutableReader{responses: map[string]bridgeReaderResponse{
		bridgeReaderKey(evidence.SideBase, input.path): {
			availability: input.availability,
			bytes:        []byte(input.targetBytes),
		},
	}})
	if err != nil {
		return validation.ValidatedReview{}, nil, err
	}
	groups, err := VerifyValidatedEvidence(context.Background(), verifier, review.EvidenceClaims())
	if err != nil {
		return validation.ValidatedReview{}, nil, err
	}
	return review, groups, nil
}

func coordinatorOutputOutcome(job InvocationJob, output ValidatedRoleOutput) AttemptOutcome {
	outcome, err := NewAttemptOutcome(job, &output, nil)
	if err != nil {
		return coordinatorInternalInvariantOutcome(job)
	}
	return outcome
}

func coordinatorInternalInvariantOutcome(job InvocationJob) AttemptOutcome {
	condition := AttemptConditionInternalInvariant
	outcome, err := NewAttemptOutcome(job, nil, &condition)
	if err != nil {
		return AttemptOutcome{}
	}
	return outcome
}

func coordinatorConditionOutcome(_ *testing.T, job InvocationJob, condition AttemptCondition) AttemptOutcome {
	outcome, err := NewAttemptOutcome(job, nil, &condition)
	if err != nil {
		return coordinatorInternalInvariantOutcome(job)
	}
	return outcome
}

func coordinatorRoleByRole(t *testing.T, result CoordinatorResult, role domain.Role) CoordinatorRoleSummary {
	t.Helper()
	for _, summary := range result.RoleSummaries() {
		if summary.Role() == role {
			return summary
		}
	}
	t.Fatalf("result has no summary for role %q", role)
	return CoordinatorRoleSummary{}
}

func coordinatorRandomCompletionResult(t *testing.T, assignments []Assignment, receipt RunBudgetReceipt, releaseOrder []domain.Role) CoordinatorResult {
	t.Helper()
	entered := make(chan domain.Role, len(assignments))
	delivered := make(chan domain.Role, len(assignments))
	releases := make(map[domain.Role]chan struct{}, len(assignments))
	for _, role := range domain.CoreRoleOrder() {
		releases[role] = make(chan struct{})
	}
	runtime := &coordinatorTestRuntime{invoke: func(_ context.Context, job InvocationJob) AttemptOutcome {
		entered <- job.Role()
		<-releases[job.Role()]
		return coordinatorEvidenceOutcome(job, coordinatorEvidenceFixtureInput{
			severity:     domain.SeverityHigh,
			title:        string(job.Role()),
			path:         "src/coordinator-" + string(job.Role()) + ".go",
			quote:        string(job.Role()) + "\n",
			targetBytes:  string(job.Role()) + "\n",
			availability: evidence.ImmutableTargetAvailable,
		})
	}}
	coordinator := coordinatorTestCoordinator(t, runtime, len(assignments), receipt)
	coordinator.resultCollectedHook = func(job InvocationJob) {
		delivered <- job.Role()
	}
	done := make(chan coordinatorTestExecution, 1)
	go func() {
		result, err := coordinator.Execute(context.Background(), coordinatorTestTarget(t), assignments, "", nil)
		done <- coordinatorTestExecution{result: result, err: err}
	}()
	for range assignments {
		<-entered
	}
	for _, role := range releaseOrder {
		close(releases[role])
		if deliveredRole := <-delivered; deliveredRole != role {
			t.Fatalf("invocation result delivery = %q, want %q", deliveredRole, role)
		}
	}
	execution := <-done
	if execution.err != nil {
		t.Fatal(execution.err)
	}
	return execution.result
}

func coordinatorTraceEventIndex(
	t *testing.T,
	result CoordinatorResult,
	kind CoordinatorEventKind,
	role domain.Role,
) int {
	t.Helper()
	for index, event := range result.Trace() {
		eventRole, hasRole := event.Role()
		if event.Kind() == kind && ((!role.Valid() && !hasRole) || (hasRole && eventRole == role)) {
			return index
		}
	}
	t.Fatalf("trace has no %q event for role %q", kind, role)
	return -1
}

type coordinatorRoleTraceProjection struct {
	kind         CoordinatorEventKind
	attemptIndex int
	hasAttempt   bool
	purpose      domain.InvocationPurpose
	hasPurpose   bool
	condition    AttemptCondition
	hasCondition bool
	reason       string
}

func assertCoordinatorTraceFramingAndPerRoleEquivalence(t *testing.T, left, right CoordinatorResult) {
	t.Helper()
	assertGlobalFraming := func(label string, trace []CoordinatorTraceEvent) {
		if len(trace) < 3 {
			t.Fatalf("%s trace too short: %#v", label, trace)
		}
		for idx, event := range trace {
			if event.Ordinal() != uint64(idx+1) {
				t.Fatalf("%s trace ordinal[%d] = %d, want %d", label, idx, event.Ordinal(), idx+1)
			}
		}
		if trace[0].Kind() != CoordinatorEventRunStarted {
			t.Fatalf("%s trace[0] = %q, want %q", label, trace[0].Kind(), CoordinatorEventRunStarted)
		}
		if trace[len(trace)-2].Kind() != CoordinatorEventWorkersCloseAuthorized {
			t.Fatalf("%s trace[-2] = %q, want %q", label, trace[len(trace)-2].Kind(), CoordinatorEventWorkersCloseAuthorized)
		}
		if trace[len(trace)-1].Kind() != CoordinatorEventRunTerminal {
			t.Fatalf("%s trace[-1] = %q, want %q", label, trace[len(trace)-1].Kind(), CoordinatorEventRunTerminal)
		}
	}
	assertGlobalFraming("first", left.Trace())
	assertGlobalFraming("second", right.Trace())

	project := func(result CoordinatorResult) map[domain.Role][]coordinatorRoleTraceProjection {
		projected := make(map[domain.Role][]coordinatorRoleTraceProjection)
		attemptIndexByRole := make(map[domain.Role]map[domain.AttemptID]int)
		for _, event := range result.Trace() {
			role, hasRole := event.Role()
			if !hasRole {
				continue
			}
			entry := coordinatorRoleTraceProjection{
				kind:   event.Kind(),
				reason: event.Reason(),
			}
			if attemptID, ok := event.AttemptID(); ok {
				entry.hasAttempt = true
				byID := attemptIndexByRole[role]
				if byID == nil {
					byID = make(map[domain.AttemptID]int)
					attemptIndexByRole[role] = byID
				}
				idx, exists := byID[attemptID]
				if !exists {
					idx = len(byID)
					byID[attemptID] = idx
				}
				entry.attemptIndex = idx
			}
			if purpose, ok := event.Purpose(); ok {
				entry.purpose = purpose
				entry.hasPurpose = true
			}
			if condition, ok := event.Condition(); ok {
				entry.condition = condition
				entry.hasCondition = true
			}
			projected[role] = append(projected[role], entry)
		}
		return projected
	}

	leftProj := project(left)
	rightProj := project(right)
	if !reflect.DeepEqual(leftProj, rightProj) {
		t.Fatalf("per-role trace projections differed:\nfirst=%#v\nsecond=%#v", leftProj, rightProj)
	}
}
