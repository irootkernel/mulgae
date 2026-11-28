package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/strictjson"
)

func RecoveryDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validRecoveryDigest(value string) bool {
	_, err := domain.ParseProjectBinding(value)
	return err == nil
}

func RecoverySourceWire(obs ports.RecoverySourceObservation) artifactwire.RecoverySource {
	sel := obs.Selector()
	source := artifactwire.RecoverySource{Scope: string(sel.Scope()), Operand: sel.Value()}
	switch sel.Scope() {
	case domain.LiveSourceWorkspace:
		source.Basis = artifactwire.GitFreeWorkspace
		if obs.Git() {
			count := obs.WorkspaceCount()
			source.Basis, source.Count = artifactwire.WorkspaceCount, &count
		}
	case domain.LiveSourceStage:
		source.Basis, source.HeadState, source.InventorySHA256 = artifactwire.StageInventory, "unborn", obs.InventorySHA256()
		if obs.Head().Valid() {
			source.HeadState = "resolved"
			head := obs.Head().String()
			source.HeadOID = &head
		}
	default:
		empty, head := obs.EmptyBase(), obs.Head().String()
		source.Basis, source.EmptyBase, source.HeadOID = artifactwire.ResolvedGit, &empty, &head
		if obs.Base().Valid() {
			base := obs.Base().String()
			source.BaseOID = &base
		}
		if obs.Left().Valid() {
			left := obs.Left().String()
			_, _, operator := sel.RangeOperands()
			source.LeftOID, source.RangeOperator = &left, &operator
		}
	}
	return source
}

func DecodeRecoverySource(source artifactwire.RecoverySource) (ports.RecoverySourceObservation, error) {
	var result ports.RecoverySourceObservation
	sel, err := ports.NewLiveSourceSelector(domain.LiveSourceScope(source.Scope), source.Operand)
	if err != nil {
		return result, err
	}
	oid := func(field *string) (ports.GitObjectID, error) {
		if field == nil {
			return ports.GitObjectID{}, nil
		}
		return ports.ParseGitObjectID(*field)
	}
	head, err := oid(source.HeadOID)
	if err != nil {
		return result, err
	}
	switch source.Basis {
	case artifactwire.GitFreeWorkspace, artifactwire.WorkspaceCount:
		if sel.Scope() != domain.LiveSourceWorkspace || (source.Count != nil) != (source.Basis == artifactwire.WorkspaceCount) {
			return result, fmt.Errorf("invalid workspace recovery observation")
		}
		if source.Count != nil {
			result = ports.NewWorkspaceRecoveryObservation(true, *source.Count)
		} else {
			result = ports.NewWorkspaceRecoveryObservation(false, 0)
		}
	case artifactwire.StageInventory:
		if sel.Scope() != domain.LiveSourceStage || head.Valid() && source.HeadState != "resolved" || !head.Valid() && source.HeadState != "unborn" {
			return result, fmt.Errorf("invalid stage recovery HEAD")
		}
		result, err = ports.NewStageRecoveryObservation(head, source.InventorySHA256)
	case artifactwire.ResolvedGit:
		if source.EmptyBase == nil {
			return result, fmt.Errorf("resolved recovery source lacks base state")
		}
		base, err := oid(source.BaseOID)
		if err != nil {
			return result, err
		}
		left, err := oid(source.LeftOID)
		if err != nil {
			return result, err
		}
		_, _, operator := sel.RangeOperands()
		if sel.Scope() == domain.LiveSourceDiff {
			if source.RangeOperator == nil || *source.RangeOperator != operator {
				return result, fmt.Errorf("invalid resolved range operator")
			}
		} else if source.RangeOperator != nil {
			return result, fmt.Errorf("unexpected resolved range operator")
		}
		target, err := ports.NewLiveSourceTarget(sel, base, head, *source.EmptyBase, nil)
		if err != nil {
			return result, err
		}
		return ports.NewGitRecoveryObservation(target, left)
	default:
		return result, fmt.Errorf("unsupported recovery observation")
	}
	return result, err
}

// EncodeSelectiveRecovery produces deterministic bytes and explicit nulls for
// the nullable members of the active source variant.
func EncodeSelectiveRecovery(doc artifactwire.SelectiveRecovery) ([]byte, error) {
	source, err := EncodeRecoverySource(doc.Source)
	if err != nil {
		return nil, err
	}
	type recoveryDocument artifactwire.SelectiveRecovery
	return json.Marshal(struct {
		recoveryDocument
		Source json.RawMessage `json:"source"`
	}{recoveryDocument(doc), source})
}

// EncodeRecoverySource includes the explicit nulls used by ordinary
// recovery metadata and resume preflight.
func EncodeRecoverySource(value artifactwire.RecoverySource) (json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var source map[string]json.RawMessage
	if err := json.Unmarshal(raw, &source); err != nil {
		return nil, err
	}
	var nullable []string
	switch value.Basis {
	case artifactwire.ResolvedGit:
		nullable = []string{"base_oid", "range_operator", "left_oid"}
	case artifactwire.StageInventory:
		nullable = []string{"head_oid"}
	}
	for _, key := range nullable {
		if _, ok := source[key]; !ok {
			source[key] = json.RawMessage("null")
		}
	}
	return json.Marshal(source)
}

func DecodeSelectiveRecovery(raw []byte) (artifactwire.SelectiveRecovery, error) {
	var doc artifactwire.SelectiveRecovery
	if err := strictjson.DecodeObject(raw, &doc); err != nil {
		return doc, err
	}
	_, sessionErr := domain.ParseSessionID(doc.SessionID)
	_, runErr := domain.ParseRunID(doc.RunID)
	if doc.SchemaVersion != artifactwire.SelectiveRecoveryV1 || sessionErr != nil || runErr != nil ||
		!validRecoveryDigest(doc.SourceIdentitySHA256) || (doc.ProjectBinding == nil) != (doc.Source.Basis == artifactwire.GitFreeWorkspace) ||
		doc.ProjectBinding != nil && !validRecoveryDigest(*doc.ProjectBinding) {
		return doc, fmt.Errorf("invalid recovery identity")
	}
	if _, err := DecodeRecoverySource(doc.Source); err != nil {
		return doc, err
	}
	return doc, validateRecoveryPolicyInputs(doc)
}

func validRecoveryLayer(layer artifactwire.RecoveryLayer) bool {
	return layer.ID != "" && layer.Version != "" && validRecoveryDigest(layer.SHA256)
}

func validateRecoveryPolicyInputs(doc artifactwire.SelectiveRecovery) error {
	policy, inputs := doc.Policy, doc.Inputs
	if policy.Version != 1 || !domain.Severity(policy.CI.Threshold).Valid() ||
		policy.Extraction.Version != 1 || policy.Extraction.RoleMaxInvocations < 1 ||
		policy.Extraction.RunMaxInvocations < 1 || !validRecoveryDigest(policy.ProjectContextSHA256) || !validRecoveryLayer(policy.ReviewerGuide) {
		return fmt.Errorf("invalid recovery policy")
	}
	roles := make(map[string]artifactwire.RecoveryRole, len(policy.Roster))
	previous := -1
	for _, row := range policy.Roster {
		role := domain.Role(row.Role)
		index := slices.Index(domain.FixedRoleOrder(), role)
		if index <= previous || role.RequiredFloor() && !row.Required ||
			row.Route.Family != "grok" && row.Route.Family != "zcode" ||
			role == domain.RoleArtist && row.Route.Family != "zcode" || row.Route.Instance != row.Route.Family+"-"+row.Role {
			return fmt.Errorf("invalid recovery roster")
		}
		for _, value := range []artifactwire.RecoveryRequestedSetting{row.Model, row.Effort} {
			if value.Mode != "inherited" && value.Mode != "explicit" ||
				(value.Mode == "inherited") != (value.Value == nil) ||
				value.Value != nil && (*value.Value == "" || strings.ContainsAny(*value.Value, "\r\n\x00")) {
				return fmt.Errorf("invalid requested recovery setting")
			}
		}
		roles[row.Role], previous = row, index
	}
	templates := make(map[[2]string]bool, len(policy.Templates))
	for _, entry := range policy.Templates {
		key := [2]string{entry.Role, entry.Purpose}
		if _, ok := roles[entry.Role]; !ok || templates[key] || entry.TemplateID == "" || entry.TemplateVersion == "" || len(entry.Layers) == 0 {
			return fmt.Errorf("invalid recovery template")
		}
		for _, layer := range entry.Layers {
			if !validRecoveryLayer(layer) {
				return fmt.Errorf("invalid recovery template layer")
			}
		}
		templates[key] = true
	}
	for _, role := range policy.Roster {
		for _, purpose := range []string{"initial", "retry", "repair", "extract"} {
			if purpose != "extract" || policy.Extraction.Enabled {
				if !templates[[2]string{role.Role, purpose}] {
					return fmt.Errorf("missing recovery template purpose")
				}
			}
		}
	}
	if len(roles) == 0 || inputs.ObjectiveSHA256 != nil && !validRecoveryDigest(*inputs.ObjectiveSHA256) ||
		inputs.Requirements != nil && (inputs.Requirements.Path != "requirements/input.json" || !validRecoveryDigest(inputs.Requirements.SHA256)) {
		return fmt.Errorf("invalid recovery input identity")
	}
	if _, artist := roles[string(domain.RoleArtist)]; artist != (inputs.Artist != nil) {
		return fmt.Errorf("invalid recovery artist role binding")
	}
	if artist := inputs.Artist; artist != nil {
		if _, err := ports.NewSafeRelativePath(artist.BriefPath); err != nil {
			return err
		}
		if artist.BriefState != "missing" && artist.BriefState != "present" || (artist.BriefState == "present") != (artist.BriefSHA256 != nil) ||
			artist.BriefSHA256 != nil && !validRecoveryDigest(*artist.BriefSHA256) || len(artist.DesignSpecGlobs) == 0 ||
			artist.VisualCount < 0 || !validRecoveryDigest(artist.VisualsSHA256) ||
			doc.Source.Scope == "workspace" && artist.Automatic && artist.VisualCount != 0 {
			return fmt.Errorf("invalid artist input recovery identity")
		}
	}
	execution := doc.Execution
	if execution.MaxWorkers < 1 || execution.MaxActiveLanes < 1 || execution.MaxActiveLanes > execution.MaxWorkers ||
		execution.RunDeadlineNS < 1 || len(execution.Roles) == 0 {
		return fmt.Errorf("invalid recovery execution limits")
	}
	executed := make(map[string]bool)
	for _, role := range execution.Roles {
		if roles[role.Role].Route.Instance != role.ProviderInstance || role.ProviderInstance == "" || role.TimeoutNS < 1 || executed[role.Role] {
			return fmt.Errorf("invalid recovery execution role")
		}
		executed[role.Role] = true
	}
	for _, invocation := range execution.Invocations {
		if _, err := domain.ParseAttemptID(invocation.AttemptID); err != nil || !executed[invocation.Role] ||
			invocation.Sequence == 0 || !templates[[2]string{invocation.Role, invocation.Purpose}] {
			return fmt.Errorf("invalid recovery invocation identity")
		}
		for _, value := range []artifactwire.RecoveryObservedSetting{invocation.Model, invocation.Effort} {
			if value.State != "observed" && value.State != "unavailable" || (value.State == "unavailable") != (value.Value == nil) ||
				value.Value != nil && (*value.Value == "" || strings.ContainsAny(*value.Value, "\r\n\x00")) {
				return fmt.Errorf("invalid observed recovery setting")
			}
		}
	}
	return nil
}
