package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
)

// CompareLiveCompositeCopies verifies the child against its exact protected
// parent before a new epoch can become authoritative.
func CompareLiveCompositeCopies(parent *LiveCompositeParentMaterial, final, manifest []byte, read func(string) ([]byte, error)) error {
	if parent == nil {
		return fmt.Errorf("live composite is missing verified parent material")
	}
	var original struct {
		Roles       []artifactwire.RoleOutcome    `json:"role_outcomes"`
		Composition *artifactwire.LiveComposition `json:"live_composition"`
	}
	if err := json.Unmarshal(parent.Final, &original); err != nil {
		return err
	}
	var originalManifest ordinaryRecoveryManifest
	if err := json.Unmarshal(parent.Manifest, &originalManifest); err != nil {
		return err
	}
	var child struct {
		RunID       string                       `json:"run_id"`
		Roles       []artifactwire.RoleOutcome   `json:"role_outcomes"`
		Composition artifactwire.LiveComposition `json:"live_composition"`
	}
	if err := json.Unmarshal(final, &child); err != nil {
		return err
	}
	var childManifest ordinaryRecoveryManifest
	if err := json.Unmarshal(manifest, &childManifest); err != nil {
		return err
	}
	recoveryRaw, err := read(artifactwire.SelectiveRecoveryPath)
	if err != nil {
		return err
	}
	recovery, err := DecodeCompositeSelectiveRecovery(recoveryRaw)
	if err != nil {
		return err
	}
	if child.Composition.Parent != parent.Parent || !reflect.DeepEqual(recovery.Policy, parent.Recovery.Policy) ||
		!reflect.DeepEqual(recovery.Inputs, parent.Recovery.Inputs) || !reflect.DeepEqual(recovery.Source, parent.Recovery.Source) ||
		!equalOptional(recovery.ProjectBinding, parent.Recovery.ProjectBinding) || recovery.SourceIdentitySHA256 != parent.Recovery.SourceIdentitySHA256 ||
		len(original.Roles) != len(child.Roles) {
		return fmt.Errorf("live composite changed protected parent policy, input or selection")
	}
	copyEqual := func(parentPath, childPath string) error {
		member := parent.Support[parentPath]
		data, err := read(childPath)
		if err != nil || !member.Valid() || !bytes.Equal(data, member.Bytes()) {
			return fmt.Errorf("live composite retained member differs from its protected parent: %s", childPath)
		}
		return nil
	}
	parentSource, err := liveCompositeSourceMetadata(parent.Final)
	if err != nil {
		return err
	}
	childSource, err := liveCompositeSourceMetadata(final)
	if err != nil {
		return err
	}
	var parentFinal, childFinal ordinaryRecoveryFinal
	if err := json.Unmarshal(parent.Final, &parentFinal); err != nil {
		return err
	}
	if err := json.Unmarshal(final, &childFinal); err != nil {
		return err
	}
	imageKeys := make(map[string]bool, len(childSource.BinaryEvidence))
	for _, image := range childSource.BinaryEvidence {
		imageKeys[image.OrderKey()] = true
	}
	parentPrefix := artifactwire.RunPath(parent.Parent.SessionID, parent.Parent.RunID, "")
	parentObservation := evidence.LiveImageObservationSHA256(parentFinal.Provenance.Production.SourceTerminalReceipt)
	for _, image := range parentSource.BinaryEvidence {
		if image.ObservationSHA256 == "" {
			image.ObservationSHA256 = parentObservation
		}
		if !imageKeys[image.OrderKey()] {
			return fmt.Errorf("live composite dropped a retained binary observation")
		}
		path := strings.TrimPrefix(image.ArtifactPath, parentPrefix)
		if err := copyEqual(path, path); err != nil {
			return err
		}
		delete(imageKeys, image.OrderKey())
	}
	localObservation := evidence.LiveImageObservationSHA256(childFinal.Provenance.Production.SourceTerminalReceipt)
	for _, image := range childSource.BinaryEvidence {
		if imageKeys[image.OrderKey()] && image.ObservationSHA256 != localObservation {
			return fmt.Errorf("live composite has a foreign binary observation")
		}
	}
	retained := make(map[string]bool)
	for _, role := range original.Roles {
		if role.Outcome != "completed" && role.Outcome != "degraded" {
			continue
		}
		retained[role.Role] = true
		childRole := slices.IndexFunc(child.Roles, func(row artifactwire.RoleOutcome) bool { return row.Role == role.Role })
		if childRole < 0 || child.Roles[childRole].Outcome != role.Outcome {
			return fmt.Errorf("live composite changed retained role outcome")
		}
		index := slices.IndexFunc(child.Composition.Origins, func(origin artifactwire.LiveCompositeRoleOrigin) bool { return origin.Role == role.Role })
		if index < 0 || role.AttemptID == nil || role.ProviderInstance == nil {
			return fmt.Errorf("live composite lost a retained accepted role")
		}
		origin := child.Composition.Origins[index]
		expected := artifactwire.LiveCompositeRoleOrigin{
			Role: role.Role, AttemptID: *role.AttemptID, ProviderInstance: *role.ProviderInstance,
			SessionID: parent.Parent.SessionID, RunID: parent.Parent.RunID, ReviewID: parent.Parent.ReviewID,
			Source: parent.Recovery.Source, SourceIdentitySHA256: parent.Recovery.SourceIdentitySHA256, PublicationReceipt: &parent.Parent.Receipt,
			ExecutionReceipt:  parent.Support[artifactwire.AttemptPath(*role.AttemptID, "status.json")].SHA256(),
			ObservationSHA256: parentObservation,
		}
		if domain.Role(role.Role) == domain.RoleArtist {
			expected.Artist = parent.Recovery.Inputs.Artist
		}
		originIDs := slices.Clone(role.ValidFindingIDs)
		if original.Composition != nil {
			for _, previous := range original.Composition.Origins {
				if previous.Role != role.Role {
					continue
				}
				expected = previous
				for i, binding := range previous.FindingBindings {
					originIDs[i] = binding.OriginFindingID
				}
				if expected.RunID == parent.Parent.RunID {
					expected.PublicationReceipt = &parent.Parent.Receipt
				}
				break
			}
		} else {
			for _, attempt := range originalManifest.Attempts {
				if attempt.AttemptID == *role.AttemptID {
					expected.ReportsOnly, _ = domain.ClassifySuccessfulAttemptExtraction(domain.ParseState(attempt.ParseState), domain.ValidationState(attempt.ValidationState))
					break
				}
			}
		}
		childBindings := origin.FindingBindings
		origin.FindingBindings, expected.FindingBindings = nil, nil
		if !reflect.DeepEqual(origin, expected) || len(childBindings) != len(originIDs) {
			return fmt.Errorf("live composite rebound a retained role origin")
		}
		if err := copyEqual(artifactwire.RoleReportPath(role.Role), artifactwire.RoleReportPath(role.Role)); err != nil {
			return err
		}
		for _, binding := range childBindings {
			i := slices.Index(originIDs, binding.OriginFindingID)
			if i < 0 {
				return fmt.Errorf("live composite rebound a retained finding identity")
			}
			from := "excerpts/" + artifactwire.FindingName(role.ValidFindingIDs[i])
			to := "excerpts/" + artifactwire.FindingName(binding.FindingID)
			if err := compareNormalizedFinding(parent.Support[from].Bytes(), binding.FindingID, to, read); err != nil {
				return err
			}
		}
	}
	for _, origin := range child.Composition.Origins {
		if retained[origin.Role] != (origin.RunID != child.RunID) {
			return fmt.Errorf("live composite retained role partition differs from protected parent")
		}
	}
	if originalManifest.Requirements != nil {
		if childManifest.Requirements == nil {
			return fmt.Errorf("live composite omitted verified requirements")
		}
		if err := copyEqual(validation.RequirementsInputPath, validation.RequirementsInputPath); err != nil {
			return err
		}
		var requirements struct {
			Items []struct {
				Role string `json:"owner_role"`
				Path string `json:"content_path"`
			} `json:"items"`
		}
		if err := json.Unmarshal(parent.Support[validation.RequirementsSupportPath].Bytes(), &requirements); err != nil {
			return err
		}
		for _, item := range requirements.Items {
			if retained[item.Role] {
				if err := copyEqual(item.Path, item.Path); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func compareNormalizedFinding(parent []byte, id, path string, read func(string) ([]byte, error)) error {
	var before, after map[string]any
	if err := json.Unmarshal(parent, &before); err != nil {
		return err
	}
	raw, err := read(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &after); err != nil {
		return err
	}
	before["id"] = id
	if !reflect.DeepEqual(before, after) {
		return fmt.Errorf("live composite changed retained finding %s", id)
	}
	return nil
}
