package artifactwire

const (
	SelectiveRecoveryV2       = "mulgae-selective-recovery.v2"
	SelectiveRecoveryV2Schema = "https://mulgae.local/schemas/mulgae-selective-recovery.v2.schema.json"
	SupportIndexV6            = "mulgae-run-support-index.v6"
	SupportIndexV6Schema      = "https://mulgae.local/schemas/mulgae-run-support-index.v6.schema.json"
)

// LiveCompositeParent binds the immediate verified publication, independent
// of the source selection digest or any retained role's earlier origin.
type LiveCompositeParent struct {
	SessionID string `json:"session_id"`
	RunID     string `json:"run_id"`
	ReviewID  string `json:"review_id"`
	Receipt   string `json:"publication_receipt"`
}

type LiveComposition struct {
	Parent  LiveCompositeParent       `json:"parent"`
	Origins []LiveCompositeRoleOrigin `json:"origins"`
}

// LiveCompositeRoleOrigin identifies the first committed contribution of a
// role. Local contributions name their verified execution instead of a
// publication receipt that cannot exist until the containing run commits.
type LiveCompositeRoleOrigin struct {
	Role                 string               `json:"role"`
	SessionID            string               `json:"session_id"`
	RunID                string               `json:"run_id"`
	ReviewID             string               `json:"review_id"`
	AttemptID            string               `json:"attempt_id"`
	ProviderInstance     string               `json:"provider_instance"`
	SourceIdentitySHA256 string               `json:"source_identity_sha256"`
	Source               RecoverySource       `json:"source"`
	PublicationReceipt   *string              `json:"publication_receipt"`
	ExecutionReceipt     string               `json:"execution_receipt"`
	ObservationSHA256    string               `json:"observation_sha256"`
	ReportsOnly          bool                 `json:"reports_only"`
	Artist               *RecoveryArtist      `json:"artist"`
	FindingBindings      []LiveFindingBinding `json:"finding_bindings"`
}

type LiveFindingBinding struct {
	FindingID       string `json:"finding_id"`
	OriginFindingID string `json:"origin_finding_id"`
}

// CompositeAttempt is the public immutable attempt reference and availability.
type CompositeAttempt struct {
	Role               string `json:"role"`
	SessionID          string `json:"session_id"`
	RunID              string `json:"run_id"`
	ReviewID           string `json:"review_id"`
	AttemptID          string `json:"attempt_id"`
	PublicationReceipt string `json:"publication_receipt"`
	SourceSHA256       string `json:"source_identity_sha256"`
	Reused             bool   `json:"reused"`
	Availability       string `json:"availability"`
}

type CompositeSelectiveRecovery struct {
	SelectiveRecovery
	Composition LiveComposition `json:"live_composition"`
	Artist      *RecoveryArtist `json:"execution_artist"`
}

func LiveOriginReceiptPath(role string) string { return "support/origins/" + role + ".json" }
