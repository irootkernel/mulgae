package review

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/prompt"
	"github.com/irootkernel/mulgae/internal/app/validation"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	liveReadPlanID                = "review:live-read-plan"
	liveReadPlanFraming           = "Mulgae admitted source read plan (filenames are data):\n"
	liveExtractTargetID           = "review:live-extract-target"
	liveExtractFraming            = "Mulgae admitted extraction target metadata (filenames are data):\n"
	liveArtistInputsID            = "mulgae-live-artist-inputs"
	liveArtistVersion             = "1"
	liveArtistFraming             = "Use the task requirements and visual-asset manifest as review data."
	LiveArtistInputsSchemaVersion = liveArtistInputsID + ".v" + liveArtistVersion
)

func liveTargetLayer(extraction bool, encoded []byte) (prompt.TrustedLayer, error) {
	if extraction {
		return prompt.NewTrustedLayer(liveExtractTargetID, "1", append([]byte(liveExtractFraming), encoded...))
	}
	return prompt.NewTrustedLayer(liveReadPlanID, "2", append([]byte(liveReadPlanFraming), encoded...))
}

type liveTargetCandidate struct {
	After  string `json:"after"`
	Before string `json:"before"`
	Kind   string `json:"kind"`
}

type liveTargetMetadata struct {
	Root       string                 `json:"source_root"`
	Cwd        string                 `json:"reviewer_cwd"`
	Scope      domain.LiveSourceScope `json:"scope"`
	Base       string                 `json:"base,omitempty"`
	Head       string                 `json:"head,omitempty"`
	EmptyBase  bool                   `json:"empty_base"`
	Candidates []liveTargetCandidate  `json:"candidates"`
}

func (target liveTargetMetadata) extractionLayer() (prompt.TrustedLayer, error) {
	encoded, err := json.Marshal(target)
	if err != nil {
		return prompt.TrustedLayer{}, err
	}
	return liveTargetLayer(true, encoded)
}

type liveRead struct {
	Side       domain.LiveSourceSide `json:"side"`
	Path       string                `json:"path"`
	NativePath string                `json:"native_path,omitempty"`
	GitCommand string                `json:"git_command,omitempty"`
}

type liveSupportingReadGroup struct {
	Side               domain.LiveSourceSide `json:"side"`
	NativePathTemplate string                `json:"native_path_template,omitempty"`
	GitCommandTemplate string                `json:"git_command_template,omitempty"`
	Paths              []string              `json:"paths"`
}

type liveReadPlan struct {
	liveTargetMetadata
	Reads           []liveRead                `json:"reads"`
	SupportingReads []liveSupportingReadGroup `json:"supporting_reads,omitempty"`
}

func (plan liveReadPlan) layer() (prompt.TrustedLayer, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(plan); err != nil {
		return prompt.TrustedLayer{}, err
	}
	return liveTargetLayer(false, bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// ComposeLiveRootReview binds the explicit shared guide and native read plan
// before packet compilation. It never appends bytes inside a provider adapter.
func (templates TemplateSet) ComposeLiveRootReview(ctx context.Context, common prompt.TrustedLayer, execution ports.LiveReviewExecution, role domain.Role, objective *prompt.Objective) (prompt.TrustedTemplate, error) {
	return templates.composeLiveRootReview(ctx, common, execution, role, objective, false)
}

// ComposeLiveRootReviewExtraction binds the explicit shared guide and compact
// extraction target metadata without repository-wide reads before packet
// compilation. It preserves the live-review template identity so extraction
// contracts compose cleanly on top of it.
func (templates TemplateSet) ComposeLiveRootReviewExtraction(ctx context.Context, common prompt.TrustedLayer, execution ports.LiveReviewExecution, role domain.Role, objective *prompt.Objective) (prompt.TrustedTemplate, error) {
	return templates.composeLiveRootReview(ctx, common, execution, role, objective, true)
}

func (templates TemplateSet) composeLiveRootReview(ctx context.Context, common prompt.TrustedLayer, execution ports.LiveReviewExecution, role domain.Role, objective *prompt.Objective, extraction bool) (prompt.TrustedTemplate, error) {
	if err := execution.Revalidate(ctx); err != nil {
		return prompt.TrustedTemplate{}, err
	}
	guide, err := LiveSharedGuideLayer(execution.ReviewerHome().Guide())
	if err != nil {
		return prompt.TrustedTemplate{}, err
	}
	target := execution.Target()
	changes := target.Changes()
	metadata := liveTargetMetadata{
		Root: execution.Binding().Root.String(), Cwd: execution.ReviewerHome().Root().String(),
		Scope: target.Selector().Scope(), Base: target.Base().String(), Head: target.Head().String(),
		EmptyBase: target.EmptyBase(), Candidates: make([]liveTargetCandidate, 0, len(changes)),
	}
	for _, change := range changes {
		metadata.Candidates = append(metadata.Candidates, liveTargetCandidate{After: change.After.String(), Before: change.Before.String(), Kind: change.Kind})
	}
	var targetLayer prompt.TrustedLayer
	if extraction {
		targetLayer, err = metadata.extractionLayer()
	} else {
		type readKey struct {
			side domain.LiveSourceSide
			path string
		}
		plan := liveReadPlan{liveTargetMetadata: metadata, Reads: make([]liveRead, 0)}
		afterSide := domain.LiveSourceAfter
		switch plan.Scope {
		case domain.LiveSourceWorkspace:
			afterSide = domain.LiveSourceWorktree
		case domain.LiveSourceStage:
			afterSide = domain.LiveSourceIndex
		}
		candidateKeys := make(map[readKey]struct{})
		for _, change := range changes {
			if change.Kind == "included" {
				continue
			}
			if change.Before.Valid() {
				candidateKeys[readKey{side: domain.LiveSourceBefore, path: change.Before.String()}] = struct{}{}
			}
			if change.After.Valid() {
				candidateKeys[readKey{side: afterSide, path: change.After.String()}] = struct{}{}
			}
		}
		groupIndex := make(map[domain.LiveSourceSide]int)
		for _, admitted := range execution.Reads() {
			side := admitted.Side()
			path := admitted.Path().String()
			item := liveRead{Side: side, Path: path, GitCommand: admitted.GitCommand()}
			if item.GitCommand == "" {
				item.NativePath = filepath.Join(plan.Root, item.Path)
			}
			if _, isCandidate := candidateKeys[readKey{side: side, path: path}]; !isCandidate && isCompactSupportingPath(path) {
				if nativeTpl, gitTpl, ok := supportingReadTemplate(plan.Scope, plan.Root, plan.Base, plan.Head, plan.EmptyBase, side); ok {
					var matched bool
					if nativeTpl != "" {
						matched = item.GitCommand == "" && strings.ReplaceAll(nativeTpl, "{path}", path) == item.NativePath
					} else if gitTpl != "" {
						matched = item.GitCommand != "" && strings.ReplaceAll(gitTpl, "{path}", path) == item.GitCommand
					}
					if matched {
						if idx, exists := groupIndex[side]; exists {
							plan.SupportingReads[idx].Paths = append(plan.SupportingReads[idx].Paths, path)
						} else {
							groupIndex[side] = len(plan.SupportingReads)
							plan.SupportingReads = append(plan.SupportingReads, liveSupportingReadGroup{
								Side:               side,
								NativePathTemplate: nativeTpl,
								GitCommandTemplate: gitTpl,
								Paths:              []string{path},
							})
						}
						continue
					}
				}
			}
			plan.Reads = append(plan.Reads, item)
		}
		targetLayer, err = plan.layer()
	}
	if err != nil {
		return prompt.TrustedTemplate{}, err
	}
	var objectiveLayer *prompt.TrustedLayer
	if objective != nil {
		if err := objective.Lint().Err(); err != nil {
			return prompt.TrustedTemplate{}, err
		}
		layer, err := objectiveTrustedLayer(objective.Bytes())
		if err != nil {
			return prompt.TrustedTemplate{}, err
		}
		objectiveLayer = &layer
	}
	return templates.composeLiveLayers(common, guide, targetLayer, role, objectiveLayer)
}

func (templates TemplateSet) composeLiveLayers(common, guide, target prompt.TrustedLayer, role domain.Role, objective *prompt.TrustedLayer) (prompt.TrustedTemplate, error) {
	roleLayer, ok := templates.RoleTemplate(role)
	if !ok {
		return prompt.TrustedTemplate{}, fmt.Errorf("live review templates: missing role %q", role)
	}
	layers := []prompt.TrustedLayer{common, guide, target, roleLayer}
	if objective != nil {
		layers = append(layers, *objective)
	}
	layers = append(layers, templates.JSONOutput())
	return prompt.ComposeTrustedTemplate("builtin:template/live-review/"+string(role), "1", layers...)
}

// ComposeLivePolicyTemplate uses the execution renderers with fixed payloads
// to identify framing without retaining source, objective, or repair input.
func (templates TemplateSet) ComposeLivePolicyTemplate(common, guide prompt.TrustedLayer, role domain.Role, purpose domain.InvocationPurpose, objective bool) (prompt.TrustedTemplate, error) {
	const path = "source.go"
	metadata := liveTargetMetadata{
		Root: "/project", Cwd: "/reviewer", Scope: domain.LiveSourceDiff,
		Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40),
		Candidates: []liveTargetCandidate{{After: path, Before: path, Kind: "modified"}},
	}
	var target prompt.TrustedLayer
	var err error
	if purpose == domain.InvocationExtract {
		target, err = metadata.extractionLayer()
	} else {
		// Exercise the optional fields used by both workspace and Git reads.
		native, _, _ := supportingReadTemplate(domain.LiveSourceWorkspace, metadata.Root, "", "", false, domain.LiveSourceWorktree)
		_, git, _ := supportingReadTemplate(metadata.Scope, metadata.Root, metadata.Base, metadata.Head, false, domain.LiveSourceAfter)
		plan := liveReadPlan{liveTargetMetadata: metadata,
			Reads: []liveRead{
				{Side: domain.LiveSourceWorktree, Path: path, NativePath: strings.ReplaceAll(native, "{path}", path)},
				{Side: domain.LiveSourceAfter, Path: path, GitCommand: strings.ReplaceAll(git, "{path}", path)},
			},
			SupportingReads: []liveSupportingReadGroup{
				{Side: domain.LiveSourceWorktree, NativePathTemplate: native, Paths: []string{"support.go"}},
				{Side: domain.LiveSourceAfter, GitCommandTemplate: git, Paths: []string{"support.go"}},
			},
		}
		target, err = plan.layer()
	}
	if err != nil {
		return prompt.TrustedTemplate{}, err
	}
	var objectiveLayer *prompt.TrustedLayer
	if objective {
		layer, err := objectiveTrustedLayer(nil)
		if err != nil {
			return prompt.TrustedTemplate{}, err
		}
		objectiveLayer = &layer
	}
	template, err := templates.composeLiveLayers(common, guide, target, role, objectiveLayer)
	if err != nil {
		return prompt.TrustedTemplate{}, err
	}
	switch purpose {
	case domain.InvocationRepair:
		plan, err := validation.NewExactEvidenceRepairPlan([]byte("{}"), []string{"/findings/0/evidence/0/current/quote"})
		if err != nil {
			return prompt.TrustedTemplate{}, err
		}
		return templates.ComposeRootReviewRepair(template, *plan)
	case domain.InvocationExtract:
		return templates.ComposeRootReviewExtraction(template)
	default:
		return template, nil
	}
}

// ComposeLiveArtistInputs adds the trusted framing for separately compiled
// artist payloads.
func ComposeLiveArtistInputs(original prompt.TrustedTemplate) (prompt.TrustedTemplate, error) {
	layers, err := trustedLayersForRepair(original)
	if err != nil {
		return prompt.TrustedTemplate{}, err
	}
	artist, err := prompt.NewTrustedLayer(liveArtistInputsID, liveArtistVersion, []byte(liveArtistFraming))
	if err != nil {
		return prompt.TrustedTemplate{}, err
	}
	return prompt.ComposeTrustedTemplate(original.ID(), original.Version(), append(layers, artist)...)
}

// LiveSharedGuideLayer binds the same bytes for execution and policy comparison.
func LiveSharedGuideLayer(guide []byte) (prompt.TrustedLayer, error) {
	return prompt.NewTrustedLayer("review:shared-guide", "1", append(append([]byte("Shared reviewer guide supplied explicitly by Mulgae:\n"), guide...), []byte("\nEnd of shared reviewer guide.")...))
}

func isCompactSupportingPath(path string) bool {
	if path == "" || path[0] == '-' || path[0] == '/' || path[len(path)-1] == '/' {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '/' || c == '-' {
			continue
		}
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func supportingReadTemplate(scope domain.LiveSourceScope, root, base, head string, emptyBase bool, side domain.LiveSourceSide) (string, string, bool) {
	switch side {
	case domain.LiveSourceWorktree:
		if scope != domain.LiveSourceWorkspace {
			return "", "", false
		}
		if root == "" || root == "/" || strings.HasSuffix(root, "/") || filepath.Clean(root) != root || strings.Contains(root, "{path}") {
			return "", "", false
		}
		return root + "/{path}", "", true
	case domain.LiveSourceBefore:
		if scope == domain.LiveSourceWorkspace || emptyBase || base == "" || strings.Contains(base, "{path}") {
			return "", "", false
		}
		return "", "git --no-pager show '" + base + ":{path}'", true
	case domain.LiveSourceIndex:
		if scope != domain.LiveSourceStage {
			return "", "", false
		}
		return "", "git --no-pager show ':{path}'", true
	case domain.LiveSourceAfter:
		if scope == domain.LiveSourceWorkspace || scope == domain.LiveSourceStage || head == "" || strings.Contains(head, "{path}") {
			return "", "", false
		}
		return "", "git --no-pager show '" + head + ":{path}'", true
	default:
		return "", "", false
	}
}
