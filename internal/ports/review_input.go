package ports

import (
	"context"
	"fmt"
	"strings"
)

type ReviewInputChannel string

const (
	ReviewInputTarget    ReviewInputChannel = "review_target"
	ReviewInputReference ReviewInputChannel = "reference_snapshot"
	ReviewInputObjective ReviewInputChannel = "objective"
	ReviewInputPacket    ReviewInputChannel = "provider_packet"
)

func (channel ReviewInputChannel) Valid() bool {
	switch channel {
	case ReviewInputTarget, ReviewInputReference, ReviewInputObjective, ReviewInputPacket:
		return true
	default:
		return false
	}
}

type ReviewInputVerdict string

const (
	ReviewInputClean   ReviewInputVerdict = "clean"
	ReviewInputBlocked ReviewInputVerdict = "blocked"
)

type ReviewInputDetection struct {
	verdict      ReviewInputVerdict
	detectorCode string
	count        int
}

func NewReviewInputDetection(verdict ReviewInputVerdict, detectorCode string, count int) (ReviewInputDetection, error) {
	switch verdict {
	case ReviewInputClean:
		if detectorCode != "" || count != 0 {
			return ReviewInputDetection{}, fmt.Errorf("review input detection: clean result carries findings")
		}
	case ReviewInputBlocked:
		if detectorCode == "" || count < 1 || len(detectorCode) > 128 || strings.ContainsAny(detectorCode, "\x00\r\n") {
			return ReviewInputDetection{}, fmt.Errorf("review input detection: invalid blocked result")
		}
	default:
		return ReviewInputDetection{}, fmt.Errorf("review input detection: invalid verdict")
	}
	return ReviewInputDetection{verdict: verdict, detectorCode: detectorCode, count: count}, nil
}
func (detection ReviewInputDetection) Verdict() ReviewInputVerdict { return detection.verdict }
func (detection ReviewInputDetection) DetectorCode() string        { return detection.detectorCode }
func (detection ReviewInputDetection) Count() int                  { return detection.count }
func (detection ReviewInputDetection) Valid() bool {
	_, err := NewReviewInputDetection(detection.verdict, detection.detectorCode, detection.count)
	return err == nil
}

type ReviewInputContentDetector interface {
	DetectReviewInput(context.Context, ReviewInputChannel, string, []byte) (ReviewInputDetection, error)
}

// ArtistReviewInputs identifies one review-scoped brief and primary visual
// discovery hints. Paths remain project-relative and are interpreted by
// the live source reader against the selected workspace, index, or Git objects.
type ArtistReviewInputs struct {
	briefPath       string
	designSpecGlobs []string
	automatic       bool
}

func NewArtistReviewInputs(briefPath string, designSpecGlobs []string) (ArtistReviewInputs, error) {
	if briefPath == "" || len(designSpecGlobs) == 0 || len(designSpecGlobs) > 16 {
		return ArtistReviewInputs{}, fmt.Errorf("artist review inputs: brief and visual references are required")
	}
	return ArtistReviewInputs{briefPath: briefPath, designSpecGlobs: append([]string(nil), designSpecGlobs...)}, nil
}

// NewAutomaticArtistReviewInputs marks project-default artist selection. Image
// discovery supplies primary evidence but does not gate the code-only role.
func NewAutomaticArtistReviewInputs(briefPath string, designSpecGlobs []string) (ArtistReviewInputs, error) {
	inputs, err := NewArtistReviewInputs(briefPath, designSpecGlobs)
	if err != nil {
		return ArtistReviewInputs{}, err
	}
	inputs.automatic = true
	return inputs, nil
}

func (inputs ArtistReviewInputs) BriefPath() string { return inputs.briefPath }
func (inputs ArtistReviewInputs) DesignSpecGlobs() []string {
	return append([]string(nil), inputs.designSpecGlobs...)
}
func (inputs ArtistReviewInputs) Automatic() bool { return inputs.automatic }
func (inputs ArtistReviewInputs) Valid() bool {
	validated, err := NewArtistReviewInputs(inputs.briefPath, inputs.designSpecGlobs)
	_ = validated
	return err == nil
}
