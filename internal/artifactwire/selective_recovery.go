package artifactwire

const (
	SelectiveRecoveryV1       = "mulgae-selective-recovery.v1"
	SelectiveRecoveryV1Schema = "https://mulgae.local/schemas/mulgae-selective-recovery.v1.schema.json"
	SelectiveRecoveryPath     = "support/selective-recovery.json"
	WorkspaceCount            = "workspace_count"
	GitFreeWorkspace          = "git_free_workspace"
	StageInventory            = "stage_inventory"
	ResolvedGit               = "resolved_git"
)

type SelectiveRecovery struct {
	SchemaVersion        string            `json:"schema_version"`
	SessionID            string            `json:"session_id"`
	RunID                string            `json:"run_id"`
	ProjectBinding       *string           `json:"project_binding"`
	SourceIdentitySHA256 string            `json:"source_identity_sha256"`
	Source               RecoverySource    `json:"source"`
	Policy               RecoveryPolicy    `json:"policy"`
	Inputs               RecoveryInputs    `json:"inputs"`
	Execution            RecoveryExecution `json:"execution"`
}

type RecoverySource struct {
	Basis           string  `json:"basis"`
	Scope           string  `json:"scope"`
	Operand         string  `json:"operand"`
	Count           *uint64 `json:"change_count,omitempty"`
	HeadState       string  `json:"head_state,omitempty"`
	InventorySHA256 string  `json:"index_inventory_sha256,omitempty"`
	HeadOID         *string `json:"head_oid,omitempty"`
	BaseOID         *string `json:"base_oid,omitempty"`
	EmptyBase       *bool   `json:"empty_base,omitempty"`
	RangeOperator   *string `json:"range_operator,omitempty"`
	LeftOID         *string `json:"left_oid,omitempty"`
}

type RecoverySourceSummary struct {
	Basis                string  `json:"basis"`
	WorkspaceChangeCount *uint64 `json:"workspace_change_count"`
}

type RecoveryPolicy struct {
	Version              int                `json:"descriptor_version"`
	Roster               []RecoveryRole     `json:"roster"`
	CI                   RecoveryCI         `json:"ci"`
	Extraction           RecoveryExtraction `json:"extraction"`
	ProjectContextSHA256 string             `json:"project_context_sha256"`
	ReviewerGuide        RecoveryLayer      `json:"reviewer_guide"`
	Templates            []RecoveryTemplate `json:"prompt_templates"`
}

type RecoveryRole struct {
	Role     string                   `json:"role"`
	Required bool                     `json:"required"`
	Route    RecoveryRoute            `json:"route"`
	Model    RecoveryRequestedSetting `json:"requested_model"`
	Effort   RecoveryRequestedSetting `json:"requested_effort"`
}

type RecoveryRoute struct {
	Family   string `json:"provider_family"`
	Instance string `json:"provider_instance"`
}

type RecoveryRequestedSetting struct {
	Mode  string  `json:"mode"`
	Value *string `json:"value"`
}

type RecoveryObservedSetting struct {
	State string  `json:"state"`
	Value *string `json:"value"`
}

type RecoveryCI struct {
	RequestChangesFails   bool   `json:"request_changes_fails"`
	DegradedReviewFails   bool   `json:"degraded_review_fails"`
	IncompleteReviewFails bool   `json:"incomplete_review_fails"`
	Threshold             string `json:"request_changes_at_or_above"`
}

type RecoveryExtraction struct {
	Enabled            bool `json:"enabled"`
	Version            int  `json:"policy_version"`
	RoleMaxInvocations int  `json:"role_max_invocations"`
	RunMaxInvocations  int  `json:"run_max_invocations"`
}

type RecoveryLayer struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type RecoveryTemplate struct {
	Role            string          `json:"role"`
	Purpose         string          `json:"purpose"`
	TemplateID      string          `json:"template_id"`
	TemplateVersion string          `json:"template_version"`
	Layers          []RecoveryLayer `json:"layers"`
}

type RecoveryInputs struct {
	ObjectiveSHA256 *string               `json:"objective_sha256"`
	Requirements    *RecoveryRequirements `json:"requirements"`
	Artist          *RecoveryArtist       `json:"artist"`
}

type RecoveryRequirements struct {
	Path   string `json:"input_path"`
	SHA256 string `json:"input_sha256"`
}

type RecoveryArtist struct {
	BriefPath       string   `json:"brief_path"`
	DesignSpecGlobs []string `json:"design_spec_globs"`
	Automatic       bool     `json:"automatic"`
	BriefState      string   `json:"brief_state"`
	BriefSHA256     *string  `json:"brief_sha256"`
	VisualCount     int      `json:"visual_count"`
	VisualsSHA256   string   `json:"visuals_sha256"`
}

type RecoveryExecution struct {
	MaxWorkers     int                     `json:"max_workers"`
	MaxActiveLanes int                     `json:"max_active_lanes"`
	RunDeadlineNS  int64                   `json:"run_deadline_ns"`
	Roles          []RecoveryExecutionRole `json:"roles"`
	Invocations    []RecoveryInvocation    `json:"invocations"`
}

type RecoveryExecutionRole struct {
	Role             string `json:"role"`
	ProviderInstance string `json:"provider_instance"`
	TimeoutNS        int64  `json:"timeout_ns"`
}

type RecoveryInvocation struct {
	Role      string                  `json:"role"`
	AttemptID string                  `json:"attempt_id"`
	Sequence  uint64                  `json:"invocation_sequence"`
	Purpose   string                  `json:"purpose"`
	Model     RecoveryObservedSetting `json:"observed_model"`
	Effort    RecoveryObservedSetting `json:"observed_effort"`
}
