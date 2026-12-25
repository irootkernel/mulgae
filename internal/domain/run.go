package domain

import "fmt"

type Run struct {
	id          RunID
	sessionID   SessionID
	runType     RunType
	state       RunState
	parentRunID RunID
	hasParent   bool
	sourceRunID RunID
	hasSource   bool
	target      TargetIdentity
	roles       []RoleTask
}

func newRun(id RunID, sessionID SessionID, runType RunType, target TargetIdentity, roles []RoleTask) (Run, error) {
	if _, err := ParseRunID(id.String()); err != nil {
		return Run{}, fmt.Errorf("run: %w: invalid run ID: %v", ErrInvariant, err)
	}
	if _, err := ParseSessionID(sessionID.String()); err != nil {
		return Run{}, fmt.Errorf("run: %w: invalid session ID: %v", ErrInvariant, err)
	}
	if !runType.Valid() {
		return Run{}, fmt.Errorf("run: %w: invalid type %q", ErrInvariant, runType)
	}
	if target.Kind() == "" {
		return Run{}, fmt.Errorf("run: %w: target identity is required", ErrInvariant)
	}
	canonicalRoles, err := validateRoleTasks(roles)
	if err != nil {
		return Run{}, err
	}
	return Run{
		id:        id,
		sessionID: sessionID,
		runType:   runType,
		state:     RunPending,
		target:    target,
		roles:     canonicalRoles,
	}, nil
}

func validateRoleTasks(roles []RoleTask) ([]RoleTask, error) {
	if len(roles) == 0 {
		return nil, fmt.Errorf("run: %w: at least one role task is required", ErrInvariant)
	}
	seen := make(map[Role]RoleTask, len(roles))
	for _, task := range roles {
		if !task.Role().Valid() {
			return nil, fmt.Errorf("run: %w: invalid role task", ErrInvariant)
		}
		if task.Role().RequiredFloor() && !task.Required() {
			return nil, fmt.Errorf("run: %w: selected required-floor role %q is not required", ErrInvariant, task.Role())
		}
		if task.State() != RoleTaskPending {
			return nil, fmt.Errorf("run: %w: fresh role task %q is not pending", ErrInvariant, task.Role())
		}
		if _, duplicate := seen[task.Role()]; duplicate {
			return nil, fmt.Errorf("run: %w: duplicate role task %q", ErrInvariant, task.Role())
		}
		seen[task.Role()] = task
	}
	canonical := make([]RoleTask, 0, len(roles))
	for _, role := range FixedRoleOrder() {
		if task, exists := seen[role]; exists {
			canonical = append(canonical, task)
		}
	}
	return canonical, nil
}

func (run *Run) Transition(next RunState) error {
	if run == nil {
		return fmt.Errorf("run: %w: nil receiver", ErrInvariant)
	}
	if err := run.state.RequireTransition(next); err != nil {
		return err
	}
	switch next {
	case RunCompleted:
		for _, task := range run.roles {
			if task.State() != RoleTaskSucceeded {
				return fmt.Errorf("run: %w: completion requires every selected role to succeed", ErrInvariant)
			}
		}
	case RunDegraded:
		optionalNonSuccess := false
		for _, task := range run.roles {
			if !roleTaskTerminal(task.State()) {
				return fmt.Errorf("run: %w: degradation requires every selected role to be terminal", ErrInvariant)
			}
			if task.Required() && task.State() != RoleTaskSucceeded {
				return fmt.Errorf("run: %w: degradation requires every required role to succeed", ErrInvariant)
			}
			if !task.Required() && task.State() != RoleTaskSucceeded {
				optionalNonSuccess = true
			}
		}
		if !optionalNonSuccess {
			return fmt.Errorf("run: %w: degradation requires an optional non-success result", ErrInvariant)
		}
	}
	run.state = next
	return nil
}

func roleTaskTerminal(state RoleTaskState) bool {
	switch state {
	case RoleTaskSucceeded, RoleTaskFailed, RoleTaskCancelled, RoleTaskBlocked:
		return true
	default:
		return false
	}
}

func (run *Run) TransitionRole(role Role, next RoleTaskState) error {
	if run == nil {
		return fmt.Errorf("run: %w: nil receiver", ErrInvariant)
	}
	if run.state != RunRunning {
		return fmt.Errorf("run: %w: role tasks can transition only while run is running", ErrInvariant)
	}
	if !role.Valid() {
		return fmt.Errorf("run: %w: invalid role %q", ErrInvariant, role)
	}
	for index := range run.roles {
		if run.roles[index].Role() == role {
			return run.roles[index].transition(next)
		}
	}
	return fmt.Errorf("run: %w: role %q is not selected", ErrInvariant, role)
}

func (run Run) ID() RunID                  { return run.id }
func (run Run) SessionID() SessionID       { return run.sessionID }
func (run Run) Type() RunType              { return run.runType }
func (run Run) State() RunState            { return run.state }
func (run Run) ParentRunID() (RunID, bool) { return run.parentRunID, run.hasParent }
func (run Run) SourceRunID() (RunID, bool) { return run.sourceRunID, run.hasSource }
func (run Run) Target() TargetIdentity     { return run.target }
func (run Run) RoleTasks() []RoleTask      { return append([]RoleTask(nil), run.roles...) }
