package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/app/review"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestRenderIsDeterministicAndCoversCommittedReview(t *testing.T) {
	run, review := reportCommittedFixture(t)
	reader := &reportReader{review: review, excerpt: []byte("line one\nline two")}
	service := mustReportService(t, reader)

	first, err := service.Render(context.Background(), run)
	if err != nil {
		t.Fatalf("first Render() error = %v", err)
	}
	second, err := service.Render(context.Background(), run)
	if err != nil {
		t.Fatalf("second Render() error = %v", err)
	}
	if string(first.Bytes()) != string(second.Bytes()) {
		t.Fatalf("repeated Render() bytes differ:\nfirst:\n%s\nsecond:\n%s", first.Bytes(), second.Bytes())
	}
	if reader.readCalls != 2 || reader.excerptCalls != 2 {
		t.Fatalf("reader calls = read %d, excerpt %d; want exactly one of each per render", reader.readCalls, reader.excerptCalls)
	}
	if len(reader.excerptIndexes) != 2 || reader.excerptIndexes[0] != 1 || reader.excerptIndexes[1] != 1 {
		t.Fatalf("excerpt indexes = %v, want canonical index 1 for each render", reader.excerptIndexes)
	}
	for _, target := range reader.excerptTargets {
		if target != review.TargetSHA256() {
			t.Fatalf("RenderExcerpt target SHA-256 = %q, want %q", target, review.TargetSHA256())
		}
	}

	output := string(first.Bytes())
	assertReportSectionsInOrder(t, output)
	for _, expected := range []string{
		"s_019f596a-cf80-7c67-b265-f37053d51ccf",
		"r_019f596a-cfe4-7c9c-b82e-7149158243ba",
		"019f596a-d174-7321-b920-c2d312c82cc2",
		review.SourceIdentitySHA256(),
		"request_changes",
		"incomplete",
		"structured",
		"committed",
		"fail",
		"logic-provider",
		"security-provider",
		"maintainability-fallback",
		"a_019f596a-d048-79e7-b2b7-59822f012273",
		"fallback",
		"provider_unavailable",
		"logic evidence was restricted to changed files",
		"optional role did not complete",
		"repaired_valid",
		"passed",
		"request_changes_threshold, required_role_incomplete",
		"F001",
		"high",
		"description",
		"recommendation",
		review.Findings()[0].Evidence()[0].SourceExcerptSHA256(),
		review.Findings()[0].Evidence()[0].CurrentExcerptSHA256(),
		"worktree",
		"internal/example.go",
		"verified",
		base64.StdEncoding.EncodeToString([]byte("line one\nline two")),
		"provider telemetry was unavailable",
		"aggregation.json",
		"validation/final-validation.json",
		"0.1.0",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("rendered report does not contain %q", expected)
		}
	}
	if !strings.Contains(output, "Verified excerpt (base64, exact bytes):") {
		t.Fatal("rendered report does not label the exact base64 excerpt")
	}
	for _, forbidden := range []string{"approval", "approved", "authorize", "authorization", "waiver"} {
		if strings.Contains(strings.ToLower(output), forbidden) {
			t.Errorf("rendered report contains prohibited authority wording %q", forbidden)
		}
	}
	if strings.Contains(output, "\r") || !strings.HasSuffix(output, "\n") {
		t.Fatal("rendered report is not LF-terminated UTF-8 text")
	}

	mutable := first.Bytes()
	mutable[0] = '!'
	if first.Bytes()[0] == '!' {
		t.Fatal("Report exposed mutable rendered bytes")
	}
	if first.SessionID() != review.SessionID() || first.RunID() != review.RunID() || first.ReviewID() != review.ReviewID() ||
		first.FinalPath() != review.FinalPath() || first.FinalSHA256() != review.FinalSHA256() ||
		first.ManifestPath() != review.ManifestPath() || first.ManifestSHA256() != review.ManifestSHA256() ||
		first.LineageEdgePath() != review.LineageEdgePath() || first.LineageEdgeSHA256() != review.LineageEdgeSHA256() ||
		first.Epoch() != review.Epoch() || first.EpochPath() != review.EpochPath() || first.TargetSHA256() != review.TargetSHA256() {
		t.Fatal("Report source identities do not match the committed review")
	}
}

func TestCanonicalReportEvidenceItemsSupportsBoundedDeterministicEvidence(t *testing.T) {
	makeEvidence := func(index int) reportEvidenceDTO {
		quote := fmt.Sprintf("excerpt %02d\n", index)
		return reportEvidenceDTO{
			Source: reportSourceEvidenceDTO{
				SessionID:           "s_019f596a-cf80-7c67-b265-f37053d51ccf",
				RunID:               "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
				ReviewID:            "019f596a-d174-7321-b920-c2d312c82cc2",
				FindingID:           "F001",
				SourceTargetSHA256:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				SourceExcerptSHA256: fmt.Sprintf("sha256:%064x", index+1),
			},
			Current: reportCurrentEvidenceDTO{
				TargetSHA256:         "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Side:                 "worktree",
				Path:                 fmt.Sprintf("internal/example-%02d.go", index),
				LineStart:            index + 1,
				LineEnd:              index + 1,
				Quote:                quote,
				CurrentExcerptSHA256: reportCurrentExcerptDigest(t, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "worktree", fmt.Sprintf("internal/example-%02d.go", index), index+1, index+1, []byte(quote)),
				Verification:         "verified",
			},
		}
	}
	for _, count := range []int{1, 2, 20} {
		items := make([]reportEvidenceDTO, count)
		for index := range items {
			items[index] = makeEvidence(index + 1)
		}
		ordered, err := canonicalReportEvidenceItems(items)
		if err != nil || len(ordered) != count {
			t.Fatalf("canonicalReportEvidenceItems(%d) = %d items, %v", count, len(ordered), err)
		}
		for index := 1; index < len(ordered); index++ {
			if canonicalReportEvidenceKey(ordered[index-1]) >= canonicalReportEvidenceKey(ordered[index]) {
				t.Fatalf("canonical report evidence order is not strict at %d", index)
			}
		}
	}
	collision := makeEvidence(1)
	if _, err := canonicalReportEvidenceItems([]reportEvidenceDTO{collision, collision}); err == nil {
		t.Fatal("canonicalReportEvidenceItems accepted a full-tuple collision")
	}

	distinctExcerpt := makeEvidence(2)
	distinctExcerpt.Source = collision.Source
	distinctExcerpt.Current.Path = collision.Current.Path
	distinctExcerpt.Current.LineStart = collision.Current.LineStart
	distinctExcerpt.Current.LineEnd = collision.Current.LineEnd
	distinctExcerpt.Current.CurrentExcerptSHA256 = reportCurrentExcerptDigest(
		t,
		distinctExcerpt.Current.TargetSHA256,
		distinctExcerpt.Current.Side,
		distinctExcerpt.Current.Path,
		distinctExcerpt.Current.LineStart,
		distinctExcerpt.Current.LineEnd,
		[]byte(distinctExcerpt.Current.Quote),
	)
	items := []reportEvidenceDTO{collision, distinctExcerpt}
	if canonicalReportEvidenceKey(items[1]) < canonicalReportEvidenceKey(items[0]) {
		items[0], items[1] = items[1], items[0]
	}
	ordered, err := canonicalReportEvidenceItems(items)
	if err != nil {
		t.Fatalf("canonicalReportEvidenceItems() rejected distinct excerpts: %v", err)
	}
	if len(ordered) != 2 || ordered[0].Current.CurrentExcerptSHA256 == ordered[1].Current.CurrentExcerptSHA256 {
		t.Fatalf("canonicalReportEvidenceItems() did not retain distinct excerpt identities: %#v", ordered)
	}
}
func TestRenderReadinessFailureRecordsStateWithoutExcerptBytes(t *testing.T) {
	run, review := reportCommittedFixture(t)
	reader := &reportReader{
		review:     review,
		excerptErr: mustReportFailure(t, domain.FailureProviderUnavailable, "current evidence is stale"),
	}
	report, err := mustReportService(t, reader).Render(context.Background(), run)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	output := string(report.Bytes())
	if !strings.Contains(output, "Re-read verification state:** `stale`") {
		t.Fatalf("readiness state was not rendered:\n%s", output)
	}
	if strings.Contains(output, "Verified excerpt:") || strings.Contains(output, "\nline one\n") {
		t.Fatalf("readiness result fabricated excerpt bytes:\n%s", output)
	}
	if reader.readCalls != 1 || reader.excerptCalls != 1 {
		t.Fatalf("reader calls = read %d, excerpt %d; want one injected read and one excerpt request", reader.readCalls, reader.excerptCalls)
	}
}
func TestRenderRejectsMixedReadinessErrorsInBothJoinOrders(t *testing.T) {
	run, review := reportCommittedFixture(t)
	readiness := mustReportFailure(t, domain.FailureProviderUnavailable, "current evidence is stale")
	raw := errors.New("raw excerpt failure")
	cancelled := context.Canceled
	configuration := mustReportFailure(t, domain.FailureConfiguration, "excerpt configuration is invalid")
	unknownReadiness := mustReportFailure(t, domain.FailureProviderUnavailable, "unexpected readiness reason")
	cases := []struct {
		name    string
		sibling error
	}{
		{name: "raw artifact fallback", sibling: raw},
		{name: "cancellation", sibling: cancelled},
		{name: "configuration", sibling: configuration},
		{name: "unknown readiness", sibling: unknownReadiness},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			for _, readinessFirst := range []bool{true, false} {
				order := "sibling-first"
				errorsToJoin := []error{test.sibling, readiness}
				if readinessFirst {
					order = "readiness-first"
					errorsToJoin = []error{readiness, test.sibling}
				}
				t.Run(order, func(t *testing.T) {
					joined := errors.Join(errorsToJoin...)
					reader := &reportReader{review: review, excerptErr: joined}

					report, err := mustReportService(t, reader).Render(context.Background(), run)
					if err == nil {
						t.Fatalf("Render() returned a report that hid %v", test.sibling)
					}
					if !errors.Is(err, test.sibling) {
						t.Fatalf("Render() error = %v, does not retain %v", err, test.sibling)
					}
					if len(report.Bytes()) != 0 {
						t.Fatalf("Render() returned report bytes for mixed error %v", test.sibling)
					}
					if reader.readCalls != 1 || reader.excerptCalls != 1 {
						t.Fatalf("reader calls = read %d, excerpt %d; want one of each", reader.readCalls, reader.excerptCalls)
					}
				})
			}
		})
	}
}

func TestRenderPropagatesFatalTypedExcerptFailures(t *testing.T) {
	run, review := reportCommittedFixture(t)
	for _, class := range []domain.FailureClass{
		domain.FailureArtifact,
		domain.FailureSecurityPolicy,
		domain.FailureInternal,
		domain.FailureCancelled,
	} {
		t.Run(string(class), func(t *testing.T) {
			fatal := mustReportFailure(t, class, "fatal test failure")
			reader := &reportReader{review: review, excerptErr: fatal}
			_, err := mustReportService(t, reader).Render(context.Background(), run)
			if !errors.Is(err, fatal) {
				t.Fatalf("Render() error = %v, want propagated %v", err, fatal)
			}
			if reader.readCalls != 1 || reader.excerptCalls != 1 {
				t.Fatalf("reader calls = read %d, excerpt %d; want one injected read and one excerpt request", reader.readCalls, reader.excerptCalls)
			}
		})
	}
}

func TestRenderPreservesExcerptFailureOverConcurrentCancellation(t *testing.T) {
	run, review := reportCommittedFixture(t)
	for _, class := range []domain.FailureClass{
		domain.FailureInternal,
		domain.FailureArtifact,
		domain.FailureSecurityPolicy,
	} {
		t.Run(string(class), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			reader := &reportReader{
				review:       review,
				excerptErr:   mustReportFailure(t, class, "excerpt failed"),
				afterExcerpt: cancel,
			}
			_, err := mustReportService(t, reader).Render(ctx, run)
			var failure *domain.Failure
			if !errors.As(err, &failure) || failure.Class() != class {
				t.Fatalf("failure = %#v, want %q", failure, class)
			}
		})
	}
}

func TestReportFailureReductionUsesOperationalPrecedenceInBothJoinOrders(t *testing.T) {
	classes := []domain.FailureClass{
		domain.FailureInternal,
		domain.FailureSecurityPolicy,
		domain.FailureArtifact,
		domain.FailureCancelled,
		domain.FailureConfiguration,
		domain.FailureProviderUnavailable,
		domain.FailureTimeout,
		domain.FailureAuthentication,
		domain.FailureQuota,
		domain.FailureRateLimit,
		domain.FailureInvalidOutput,
	}
	for firstIndex, first := range classes {
		for _, second := range classes[firstIndex+1:] {
			firstRank := coreapp.FailurePrecedence(first)
			secondRank := coreapp.FailurePrecedence(second)
			if firstRank == secondRank {
				continue
			}
			wantRank := max(firstRank, secondRank)
			for _, failures := range [][]error{
				{mustReportFailure(t, first, "first failure"), mustReportFailure(t, second, "second failure")},
				{mustReportFailure(t, second, "second failure"), mustReportFailure(t, first, "first failure")},
			} {
				selection := reduceReportFailure(errors.Join(failures...))
				if selection.rank != wantRank {
					t.Errorf("reduced rank for %q/%q = %d, want %d", first, second, selection.rank, wantRank)
				}
			}
		}
	}
}

func TestRenderPropagatesUnknownProviderUnavailableReason(t *testing.T) {
	run, review := reportCommittedFixture(t)
	reader := &reportReader{
		review:     review,
		excerptErr: mustReportFailure(t, domain.FailureProviderUnavailable, "unexpected readiness reason"),
	}
	_, err := mustReportService(t, reader).Render(context.Background(), run)
	var failure *domain.Failure
	if !errors.As(err, &failure) ||
		failure.Class() != domain.FailureProviderUnavailable ||
		failure.Reason() != "unexpected readiness reason" {
		t.Fatalf("unknown readiness failure = %#v", failure)
	}
}

func TestRenderPropagatesCommittedReadFailureWithoutExcerpt(t *testing.T) {
	run, review := reportCommittedFixture(t)
	fatal := mustReportFailure(t, domain.FailureArtifact, "committed review is unavailable")
	reader := &reportReader{review: review, readErr: fatal}
	_, err := mustReportService(t, reader).Render(context.Background(), run)
	if !errors.Is(err, fatal) {
		t.Fatalf("Render() error = %v, want propagated %v", err, fatal)
	}
	if reader.readCalls != 1 || reader.excerptCalls != 0 {
		t.Fatalf("reader calls = read %d, excerpt %d; want one injected committed read and no excerpt", reader.readCalls, reader.excerptCalls)
	}
}
func TestRenderMarkdownRejectsFinalViewMismatchesBeforeExcerptAccess(t *testing.T) {
	t.Parallel()

	run, review := reportCommittedFixture(t)
	cases := []struct {
		name   string
		mutate func(*reportFinalDTO)
	}{
		{
			name: "target identity",
			mutate: func(value *reportFinalDTO) {
				value.Target.ContentSHA256 = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
			},
		},
		{
			name: "structured extraction status",
			mutate: func(value *reportFinalDTO) {
				value.StructuredExtractionStatus = string(domain.StructuredExtractionReportsOnly)
			},
		},
		{
			name: "role binding",
			mutate: func(value *reportFinalDTO) {
				value.RoleOutcomes[0].ProviderInstance = reportString("other-provider")
			},
		},
		{
			name: "finding title",
			mutate: func(value *reportFinalDTO) {
				value.Findings[0].Title = "tampered"
			},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			mismatched, err := reportFinalFromCommitted(review)
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(&mismatched)
			reader := &reportReader{excerpt: []byte("line one\nline two\n")}
			_, err = renderMarkdown(context.Background(), reader, run, review, mismatched)
			assertReportArtifactFailure(t, err)
			if reader.excerptCalls != 0 {
				t.Fatalf("RenderExcerpt calls = %d, want no read for final/view mismatch", reader.excerptCalls)
			}
		})
	}
}

func reportString(value string) *string {
	return &value
}
func TestRenderRejectsInvalidProvenanceReferences(t *testing.T) {
	testCases := []struct {
		name        string
		current     string
		replacement string
	}{
		{
			name:        "manifest mismatch",
			current:     `"manifest_path":"manifest.json"`,
			replacement: `"manifest_path":"other-manifest.json"`,
		},
		{
			name:        "aggregation traversal",
			current:     `"aggregation_path":"aggregation.json"`,
			replacement: `"aggregation_path":"../aggregation.json"`,
		},
		{
			name:        "final validation mismatch",
			current:     `"final_validation_path":"validation/final-validation.json"`,
			replacement: `"final_validation_path":"validation/other.json"`,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			run, review := reportCommittedFixtureWithFinal(t, func(final string) string {
				return replaceReportFixtureString(t, final, testCase.current, testCase.replacement)
			})
			reader := &reportReader{review: review, excerpt: []byte("line one\nline two")}

			_, err := mustReportService(t, reader).Render(context.Background(), run)
			assertReportArtifactFailure(t, err)
			if reader.excerptCalls != 0 {
				t.Fatalf("RenderExcerpt calls = %d, want no read for invalid provenance", reader.excerptCalls)
			}
		})
	}
}

func TestRenderRejectsExcerptThatDoesNotMatchCurrentIdentity(t *testing.T) {
	run, review := reportCommittedFixture(t)
	reader := &reportReader{review: review, excerpt: []byte("different excerpt\n")}

	_, err := mustReportService(t, reader).Render(context.Background(), run)
	assertReportArtifactFailure(t, err)
	if reader.excerptCalls != 1 {
		t.Fatalf("RenderExcerpt calls = %d, want one read", reader.excerptCalls)
	}
}
func TestRenderPreservesExactVerifiedExcerptBytes(t *testing.T) {
	t.Parallel()

	defaultExcerpt := []byte("line one\nline two")
	for _, test := range []struct {
		name    string
		excerpt []byte
	}{
		{name: "CRLF", excerpt: []byte("line one\r\nline two\r\n")},
		{name: "no final LF", excerpt: []byte("line one\nline two")},
	} {
		t.Run(test.name, func(t *testing.T) {
			excerptDigest := reportCurrentExcerptDigest(t, reportLiveSourceIdentity(t).SHA256(), "worktree", "internal/example.go", 1, 2, test.excerpt)
			run, review := reportCommittedFixtureWithFinal(t, func(final string) string {
				const prefix = `"current_excerpt_sha256":"`
				start := strings.Index(final, prefix)
				if start < 0 {
					t.Fatal("fixture has no current excerpt digest")
				}
				valueStart := start + len(prefix)
				valueEnd := strings.IndexByte(final[valueStart:], '"')
				if valueEnd < 0 {
					t.Fatal("fixture current excerpt digest is unterminated")
				}
				defaultDigest := reportCurrentExcerptDigest(t, reportLiveSourceIdentity(t).SHA256(), "worktree", "internal/example.go", 1, 2, defaultExcerpt)
				final = strings.ReplaceAll(final, defaultDigest, excerptDigest)
				if bytes.Equal(test.excerpt, defaultExcerpt) {
					return final
				}
				return replaceReportFixtureString(
					t,
					final,
					fmt.Sprintf(`"quote":%q`, string(defaultExcerpt)),
					fmt.Sprintf(`"quote":%q`, string(test.excerpt)),
				)
			})
			reader := &reportReader{review: review, excerpt: test.excerpt}
			report, err := mustReportService(t, reader).Render(context.Background(), run)
			if err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			output := string(report.Bytes())
			encoded := base64.StdEncoding.EncodeToString(test.excerpt)
			if !strings.Contains(output, "Verified excerpt (base64, exact bytes):\n```base64\n"+encoded+"\n```") {
				t.Fatalf("rendered report did not preserve an exact encoded excerpt:\n%s", output)
			}
			if strings.Contains(output, "\r") {
				t.Fatalf("rendered report normalized or emitted CR excerpt bytes:\n%s", output)
			}
		})
	}
}

func TestRenderSafelyBoundsProviderMarkdownAndHTML(t *testing.T) {
	title := "<script>alert(1)</script> ``` [run](javascript:alert(1))"
	description := "<img src=x onerror=alert(1)> ``` **bold**"
	recommendation := "<a href=\"javascript:alert(1)\">follow</a> ```"
	// Provider instances are grammar-constrained by committed role-report
	// authority; fence finding prose that may still carry Markdown/HTML.
	run, review, _, _ := reportCommittedFixtureWithMutations(
		t,
		func(final string) string {
			final = replaceReportFixtureString(t, final, `"title":"title"`, fmt.Sprintf(`"title":%q`, title))
			final = replaceReportFixtureString(t, final, `"description":"description"`, fmt.Sprintf(`"description":%q`, description))
			return replaceReportFixtureString(t, final, `"recommendation":"recommendation"`, fmt.Sprintf(`"recommendation":%q`, recommendation))
		},
		nil,
	)
	reader := &reportReader{review: review, excerpt: []byte("line one\nline two")}

	report, err := mustReportService(t, reader).Render(context.Background(), run)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	output := string(report.Bytes())

	for _, expected := range []string{
		"## ````F001 — " + title + "````",
		"````text\n" + description + "\n````",
		"````text\n" + recommendation + "\n````",
		"**Provider instance:** `logic-provider`",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("rendered report does not safely delimit %q", expected)
		}
	}
	if strings.Contains(output, "## F001 — "+title) || strings.Contains(output, "  > "+description) {
		t.Fatalf("provider Markdown was rendered outside a safe code boundary:\n%s", output)
	}
}

func TestRenderRendersSkippedRoleProvenanceAsAbsent(t *testing.T) {
	const completed = `{"role":"maintainability","required":false,"outcome":"failed","attempt_id":"a_019f596a-d0ad-77c2-8b68-0bd73e911b2e","provider_instance":"maintainability-fallback","selected_via":"fallback","valid_finding_ids":[],"failure_reason":"provider_unavailable","limitations":["optional role did not complete"]}`
	const skipped = `{"role":"maintainability","required":false,"outcome":"skipped","attempt_id":null,"provider_instance":null,"selected_via":null,"valid_finding_ids":[],"failure_reason":null,"limitations":["optional role did not complete"]}`
	const maintainabilityAttempt = `,{"attempt_id":"a_019f596a-d0ad-77c2-8b68-0bd73e911b2e","role":"maintainability","provider_instance":"maintainability-fallback","selected_as":"fallback","state":"failed","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ad-77c2-8b68-0bd73e911b2e/status.json","invocation_count":1}`
	const maintainabilityPrimaryAttempt = `,{"attempt_id":"a_019f596a-d0ae-7c12-8b68-0bd73e911b2e","role":"maintainability","provider_instance":"maintainability-primary","selected_as":"primary","state":"failed","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ae-7c12-8b68-0bd73e911b2e/status.json","invocation_count":1}`
	const maintainabilityPrimaryFailure = `{"class":"provider_unavailable","stage":"review","reason_code":"provider_unavailable","attempt_id":"a_019f596a-d0ae-7c12-8b68-0bd73e911b2e"}`
	const maintainabilityFailure = `{"class":"provider_unavailable","stage":"review","reason_code":"provider_unavailable","attempt_id":"a_019f596a-d0ad-77c2-8b68-0bd73e911b2e"}`
	run, review, _, _ := reportCommittedFixtureWithMutations(
		t,
		func(final string) string {
			final = replaceReportFixtureString(t, final, completed, skipped)
			var doc map[string]json.RawMessage
			if err := json.Unmarshal([]byte(final), &doc); err != nil {
				t.Fatal(err)
			}
			var prov map[string]any
			if err := json.Unmarshal(doc["provenance"], &prov); err != nil {
				t.Fatal(err)
			}
			lp := prov["live_production"].(map[string]any)
			kept := make([]any, 0, 2)
			for _, p := range lp["providers"].([]any) {
				if p.(map[string]any)["instance"] != "maintainability-fallback" {
					kept = append(kept, p)
				}
			}
			lp["providers"] = kept
			provRaw, _ := json.Marshal(prov)
			doc["provenance"] = provRaw
			raw, _ := json.Marshal(doc)
			return string(raw)
		},
		func(manifest string) string {
			withoutFallback := replaceReportFixtureString(t, manifest, maintainabilityAttempt, "")
			withoutPrimary := replaceReportFixtureString(t, withoutFallback, maintainabilityPrimaryAttempt, "")
			withoutFallbackFailure := replaceReportFixtureString(t, withoutPrimary, maintainabilityFailure, "")
			return replaceReportFixtureString(t, withoutFallbackFailure, maintainabilityPrimaryFailure+",", "")
		},
	)
	reader := &reportReader{review: review, excerpt: []byte("line one\nline two")}

	report, err := mustReportService(t, reader).Render(context.Background(), run)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	output := string(report.Bytes())
	for _, expected := range []string{
		"**Role provider:** `maintainability: absent`",
		"**Role attempt:** `maintainability: absent`",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("rendered report does not preserve skipped-role absence %q", expected)
		}
	}
}

// TestRenderReportsProviderIssuesForFailedRoles proves the report tells the
// operator what to do about a role that produced no review: which provider it
// ran on, why it stopped, and guidance for a new review. Mulgae no
// longer picks a replacement provider, so this section is the whole recovery
// path and must never silently go missing.
func TestRenderReportsProviderIssuesForFailedRoles(t *testing.T) {
	run, review := reportCommittedFixture(t)
	reader := &reportReader{review: review, excerpt: []byte("line one\nline two")}

	report, err := mustReportService(t, reader).Render(context.Background(), run)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	output := string(report.Bytes())

	failed := make([]query.Role, 0, len(review.Roles()))
	for _, role := range review.Roles() {
		if role.Outcome() == "failed" {
			failed = append(failed, role)
		}
	}
	if len(failed) == 0 {
		t.Fatal("fixture has no failed role to report on")
	}
	if !strings.Contains(output, "Provider issues") {
		t.Fatalf("report omitted the provider issues section:\n%s", output)
	}
	for _, role := range failed {
		reason, ok := role.FailureReason()
		if !ok {
			t.Fatalf("failed role %q carries no failure reason", role.Name())
		}
		if !strings.Contains(output, reason) {
			t.Errorf("report omitted the failure reason %q for role %q", reason, role.Name())
		}
		provider, present := role.ProviderInstance()
		if !present {
			t.Fatalf("failed role %q carries no provider instance", role.Name())
		}
		if !strings.Contains(output, "mulgae help workflows") || strings.Contains(output, "mulgae rerun") {
			t.Errorf("report does not provide current review guidance for role %q:\n%s", role.Name(), output)
		}
		wantRemediation := providerIssueRemediation(reason)
		if !strings.Contains(output, wantRemediation) {
			t.Errorf("report omitted the remediation %q for role %q:\n%s", wantRemediation, role.Name(), output)
		}
		if !strings.Contains(output, provider) {
			t.Errorf("report omitted the failed role's provider %q", provider)
		}
	}
	// Current reports must never offer retired role-recovery selectors.
	for _, role := range review.Roles() {
		if role.Outcome() == "failed" {
			continue
		}
		unwanted := "--role " + string(role.Name()) + " --provider"
		if strings.Contains(output, unwanted) {
			t.Errorf("report offered a rerun command for the successful role %q", role.Name())
		}
	}
	if strings.Contains(output, "<family>") {
		t.Fatalf("report retained provider-family placeholder:\n%s", output)
	}
}

func assertReportArtifactFailure(t *testing.T, err error) {
	t.Helper()
	var failure *domain.Failure
	if !errors.As(err, &failure) || failure.Class() != domain.FailureArtifact {
		t.Fatalf("Render() error = %v, want artifact failure", err)
	}
}

func replaceReportFixtureString(t *testing.T, value, current, replacement string) string {
	t.Helper()
	replaced := strings.Replace(value, current, replacement, 1)
	if replaced == value {
		t.Fatalf("fixture does not contain %q", current)
	}
	return replaced
}

func duplicateReportFindingEvidence(t *testing.T, value string) string {
	t.Helper()
	const opening = `"evidence":[`
	const closing = `],"recommendation":`
	start := strings.Index(value, opening)
	if start < 0 {
		t.Fatal("fixture is missing finding evidence")
	}
	start += len(opening)
	end := strings.Index(value[start:], closing)
	if end < 0 {
		t.Fatal("fixture evidence has no recommendation boundary")
	}
	end += start
	return value[:end] + "," + value[start:end] + value[end:]
}

func assertReportSectionsInOrder(t *testing.T, output string) {
	t.Helper()
	sections := []string{
		"# Run summary",
		"# Target and lineage",
		"# Outcome axes",
		"# Role coverage",
		"# Validation and repair",
		"# Findings by severity",
		"# Limitations/degradation",
		"# Artifact references",
		"# Provider/runtime provenance",
		"# CI interpretation",
	}
	previous := -1
	for _, section := range sections {
		index := strings.Index(output, section)
		if index < 0 {
			t.Errorf("rendered report is missing section %q", section)
			continue
		}
		if index <= previous {
			t.Errorf("section %q is out of order", section)
		}
		previous = index
	}
}

type reportReader struct {
	review         query.CommittedReview
	readErr        error
	excerpt        []byte
	excerptErr     error
	readCalls      int
	excerptCalls   int
	excerptTargets []string
	excerptIndexes []int
	afterExcerpt   func()
}

func (reader *reportReader) WithVerifiedSnapshot(ctx context.Context, _ ports.PublicationRun, use func(context.Context, query.ContentReader) error) error {
	return use(ctx, reader)
}

func (reader *reportReader) ReadCommitted(context.Context, ports.PublicationRun) (query.CommittedReview, error) {
	reader.readCalls++
	return reader.review, reader.readErr
}

func (reader *reportReader) RenderExcerpt(_ context.Context, _ ports.PublicationRun, _ string, targetSHA256 string) ([]byte, error) {
	reader.excerptCalls++
	reader.excerptTargets = append(reader.excerptTargets, targetSHA256)
	if reader.afterExcerpt != nil {
		reader.afterExcerpt()
	}
	return append([]byte(nil), reader.excerpt...), reader.excerptErr
}

func (reader *reportReader) RenderExcerptAt(
	ctx context.Context,
	run ports.PublicationRun,
	findingID string,
	targetSHA256 string,
	evidenceIndex int,
) ([]byte, error) {
	reader.excerptIndexes = append(reader.excerptIndexes, evidenceIndex)
	return reader.RenderExcerpt(ctx, run, findingID, targetSHA256)
}

func mustReportService(t *testing.T, reader CommittedReader) *Service {
	t.Helper()
	service, err := NewService(readerOpener{reader})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// readerOpener adapts any committed reader to the opener boundary for tests.
type readerOpener struct {
	reader CommittedReader
}

func (opener readerOpener) WithVerifiedSnapshot(ctx context.Context, _ ports.PublicationRun, use func(context.Context, query.ContentReader) error) error {
	return use(ctx, opener.reader)
}

func mustReportFailure(t *testing.T, class domain.FailureClass, reason string) *domain.Failure {
	t.Helper()
	failure, err := domain.NewFailure("report-test", class, reason, nil)
	if err != nil {
		t.Fatal(err)
	}
	return failure
}

func reportCommittedFixture(t *testing.T) (ports.PublicationRun, query.CommittedReview) {
	run, review, _, _ := reportCommittedFixtureWithMutations(t, nil, nil)
	return run, review
}

func reportCommittedFixtureWithFinal(
	t *testing.T,
	mutate func(string) string,
) (ports.PublicationRun, query.CommittedReview) {
	run, review, _, _ := reportCommittedFixtureWithMutations(t, mutate, nil)
	return run, review
}

func reportCommittedFixtureWithMutations(
	t *testing.T,
	finalMutate func(string) string,
	manifestMutate func(string) string,
) (ports.PublicationRun, query.CommittedReview, *query.Service, *reportQueryStore) {
	run, service, store := reportCommittedPartsFixture(t, finalMutate, manifestMutate)
	review, err := service.ReadCommitted(context.Background(), run)
	if err != nil {
		t.Fatalf("%v: %v", err, errors.Unwrap(err))
	}
	return run, review, service, store
}

// reportCommittedPartsFixture builds the fixture without reading it back, so
// deliberately invalid publications (for example retired-provider ancestors)
// can be constructed as store state.
func reportLiveSourceIdentity(t *testing.T) evidence.LiveSourceIdentity {
	t.Helper()
	selector, err := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := ports.NewSafeRelativePath("internal/example.go")
	target, err := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, []ports.LiveSourceChange{
		{Kind: "included", After: before},
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := evidence.NewLiveSourceIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func reportCommittedPartsFixture(
	t *testing.T,
	finalMutate func(string) string,
	manifestMutate func(string) string,
) (ports.PublicationRun, *query.Service, *reportQueryStore) {
	t.Helper()
	root, err := ports.NewAnchoredRoot("/private/report-test")
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51ccf")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
	if err != nil {
		t.Fatal(err)
	}
	reviewID, err := domain.ParseReviewID("019f596a-d174-7321-b920-c2d312c82cc2")
	if err != nil {
		t.Fatal(err)
	}
	run, err := ports.NewPublicationRun(root, sessionID, runID)
	if err != nil {
		t.Fatal(err)
	}

	prefix := sessionID.String() + "/" + runID.String()
	finalPath := reportPath(t, prefix+"/review_"+reviewID.String()+".json")
	manifestPath := reportPath(t, prefix+"/manifest.json")
	edgePath := reportPath(t, prefix+"/lineage/edge.json")
	epochPath := reportPath(t, prefix+"/epochs/epoch_000001.json")
	edge := reportArtifact(t, edgePath, []byte(`{"schema_version":"mulgae-lineage-edge.v1"}`))
	epochRecord := reportArtifact(t, epochPath, []byte(`{"schema_version":"mulgae-publication-epoch.v1"}`))
	epoch, err := ports.NewPublicationEpoch(1, epochRecord)
	if err != nil {
		t.Fatal(err)
	}

	liveID := reportLiveSourceIdentity(t)
	sourceSHA := liveID.SHA256()
	excerptBytes := []byte("line one\nline two")
	currentExcerptSHA256 := reportCurrentExcerptDigest(t, sourceSHA, "worktree", "internal/example.go", 1, 2, excerptBytes)
	receipt := "provider-namespace-terminal:v1:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sourceTerm := "source-terminal:v1:sha256:b8f1fdcf1976a581a293034551ab28d38f2b5f4272dd4677efc0e57bb717266a"
	providersJSON := fmt.Sprintf(`[
		{"family":"grok","instance":"maintainability-fallback","version":"1.0.89","executable":"/opt/mulgae-fixture/grok","executable_sha256":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","launcher":"","launcher_sha256":"","profile_generation":"fixture","adapter_profile":"grok","qualification_receipt_ids":[%q],"packet_transport_receipt_ids":[%q],"namespace_terminal_receipt":%q},
		{"family":"grok","instance":"security-provider","version":"1.0.89","executable":"/opt/mulgae-fixture/grok","executable_sha256":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","launcher":"","launcher_sha256":"","profile_generation":"fixture","adapter_profile":"grok","qualification_receipt_ids":[%q],"packet_transport_receipt_ids":[%q],"namespace_terminal_receipt":%q},
		{"family":"zcode","instance":"logic-provider","version":"0.16.5","executable":"/opt/mulgae-fixture/zcode","executable_sha256":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","launcher":"","launcher_sha256":"","profile_generation":"fixture","adapter_profile":"zcode","qualification_receipt_ids":[%q],"packet_transport_receipt_ids":[%q],"namespace_terminal_receipt":%q}
	]`, receipt, receipt, receipt, receipt, receipt, receipt, receipt, receipt, receipt)

	finalBytes := []byte(fmt.Sprintf(`{
		"schema_version":"mulgae-review-artifact.v6","session_id":%q,"run_id":%q,"review_id":%q,"run_type":"review","created_at":"2026-07-13T03:00:00Z",
		"mulgae":{"version":"0.1.0","commit":"abc123"},
		"immutable_lineage":{"parent_run_id":null,"source_run_id":null,"source_review_id":null,"source_finding_ref":null,"replay_mode":null,"lineage_edge_path":%q,"lineage_edge_sha256":%q},
		"target":{"manifest_path":"source/source.json","base_oid":null,"head_oid":null,"live_source":{"identity":%s,"source_identity_sha256":%q,"changes":[{"kind":"included","before":"","after":"internal/example.go"}],"no_change":false,"consistency":"caller_maintained","replay_availability":"unsupported","binary_evidence":[]}},
		"validation":{"status":"repaired_valid","schema_validation":"passed","semantic_validation":"passed","evidence_validation":"passed"},
		"content_verdict":"request_changes","coverage_status":"incomplete","structured_extraction_status":"structured","publication_status":"committed","ci_decision":"fail","ci_reason_codes":["request_changes_threshold","required_role_incomplete"],
		"severity_threshold":{"request_changes_at_or_above":"high","policy_source":"project_local"},
		"role_outcomes":[
			{"role":"logic","required":true,"outcome":"completed","attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","provider_instance":"logic-provider","selected_via":"primary","valid_finding_ids":["F001"],"failure_reason":null,"limitations":["logic evidence was restricted to changed files"]},
			{"role":"security","required":true,"outcome":"completed","attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","provider_instance":"security-provider","selected_via":"primary","valid_finding_ids":[],"failure_reason":null,"limitations":[]},
			{"role":"maintainability","required":false,"outcome":"failed","attempt_id":"a_019f596a-d0ad-77c2-8b68-0bd73e911b2e","provider_instance":"maintainability-fallback","selected_via":"fallback","valid_finding_ids":[],"failure_reason":"provider_unavailable","limitations":["optional role did not complete"]}
		],
		"findings":[{"id":"F001","fingerprint":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","role":"logic","provider_instance":"logic-provider","severity":"high","title":"title","description":"description","evidence":[{"source":{"session_id":%q,"run_id":%q,"review_id":%q,"finding_id":"F001","source_identity_sha256":%q,"source_excerpt_sha256":%q},"current":{"source_identity_sha256":%q,"side":"worktree","path":"internal/example.go","line_start":1,"line_end":2,"quote":"line one\nline two","current_excerpt_sha256":%q,"verification":"verified"}}],"recommendation":"recommendation","confidence":"high","lifecycle":"open"}],
		"limitations":["provider telemetry was unavailable"],
		"provenance":{"aggregation_path":"aggregation.json","final_validation_path":"validation/final-validation.json","manifest_path":"manifest.json","live_production":{"build_product":"mulgae","build_version":"0.1.0","build_commit":"abc123","objective_sha256":null,"objective_present":false,"source_identity_sha256":%q,"source_terminal_receipt":%q,"providers":%s},"recovery_source_comparison":null},
		"requirements_support":null,"recovery_support":null
	}`, sessionID.String(), runID.String(), reviewID.String(), edgePath.String(), edge.SHA256(), string(liveID.Bytes()), sourceSHA, sessionID.String(), runID.String(), reviewID.String(), sourceSHA, currentExcerptSHA256, sourceSHA, currentExcerptSHA256, sourceSHA, sourceTerm, providersJSON))
	if finalMutate != nil {
		finalBytes = []byte(finalMutate(string(finalBytes)))
	}
	finalIdentity, err := ports.NewFinalReviewIdentity(reviewID, finalPath, reportSHA(finalBytes))
	if err != nil {
		t.Fatal(err)
	}
	final, err := ports.NewFinalReviewArtifact(finalIdentity, finalBytes)
	if err != nil {
		t.Fatal(err)
	}

	manifestBytes := []byte(fmt.Sprintf(`{
		"context_refs":[],"recovery_support":null,"qualification_blocks":[],"requirements_support":null,
		"schema_version":"mulgae-run-manifest.v7","session_id":%q,"run_id":%q,"run_type":"review","state":"failed","sealed":true,"created_at":"2026-07-13T03:00:00Z","started_at":null,"completed_at":"2026-07-13T03:01:00Z","mulgae_version":"0.1.0",
		"immutable_lineage":{"parent_run_id":null,"source_run_id":null,"source_review_id":null,"source_finding_ref":null,"replay_mode":null,"lineage_edge_path":%q,"lineage_edge_sha256":%q},
		"target":{"manifest_path":"source/source.json","source_identity_sha256":%q},"selected_roles":["logic","security","maintainability"],"required_roles":["logic","security"],"attempts":[{"attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","role":"logic","provider_instance":"logic-provider","selected_as":"primary","state":"succeeded","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d048-79e7-b2b7-59822f012273/status.json","invocation_count":1},{"attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","role":"security","provider_instance":"security-provider","selected_as":"primary","state":"succeeded","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ac-7c12-8b68-0bd73e911b2e/status.json","invocation_count":1},{"attempt_id":"a_019f596a-d0ae-7c12-8b68-0bd73e911b2e","role":"maintainability","provider_instance":"maintainability-primary","selected_as":"primary","state":"failed","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ae-7c12-8b68-0bd73e911b2e/status.json","invocation_count":1},{"attempt_id":"a_019f596a-d0ad-77c2-8b68-0bd73e911b2e","role":"maintainability","provider_instance":"maintainability-fallback","selected_as":"fallback","state":"failed","parse_state":"valid","validation_state":"valid","path":"attempts/a_019f596a-d0ad-77c2-8b68-0bd73e911b2e/status.json","invocation_count":1}],
		"content_verdict":"request_changes","coverage_status":"incomplete","structured_extraction_status":"structured","publication_status":"committed","ci_decision":"fail","ci_reason_codes":["request_changes_threshold","required_role_incomplete"],"persisted_journal_state":"completed","durable_observation_class":"P2_COMMITTED","derived_publication_status":"committed","publication_authority":"P2",
		"recovery_journal":{"expected_staged":null,"expected_final":{"path":%q,"sha256":%q},"validated_candidate_sha256":%q},
		"composite_identity":{"manifest":{"path":%q},"lineage_edge":{"path":%q,"sha256":%q},"epoch":{"path":%q}},"recovery_action":"reconstruct_completed_status",
		"final_review":{"review_id":%q,"path":%q,"sha256":%q},
		"role_reports":[
			{"role":"logic","path":"role-reports/logic.md","sha256":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","byte_length":12,"provider_instance":"logic-provider","attempt_id":"a_019f596a-d048-79e7-b2b7-59822f012273","content_type":"text/markdown"},
			{"role":"security","path":"role-reports/security.md","sha256":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","byte_length":16,"provider_instance":"security-provider","attempt_id":"a_019f596a-d0ac-7c12-8b68-0bd73e911b2e","content_type":"text/markdown"}
		],
		"failures":[{"class":"provider_unavailable","stage":"review","reason_code":"provider_unavailable","attempt_id":"a_019f596a-d0ae-7c12-8b68-0bd73e911b2e"},{"class":"provider_unavailable","stage":"review","reason_code":"provider_unavailable","attempt_id":"a_019f596a-d0ad-77c2-8b68-0bd73e911b2e"}],"warnings":[],"exit_code":4
	}`, sessionID.String(), runID.String(), edgePath.String(), edge.SHA256(), sourceSHA, finalPath.String(), finalIdentity.SHA256(), finalIdentity.SHA256(), manifestPath.String(), edgePath.String(), edge.SHA256(), epochPath.String(), reviewID.String(), finalPath.String(), finalIdentity.SHA256()))
	defaultSupport := map[string]ports.ImmutablePublicationArtifact{}
	entries := make([]string, 0, 8)
	addSup := func(rel string, body []byte) ports.ImmutablePublicationArtifact {
		full := prefix + "/" + rel
		art := reportArtifact(t, reportPath(t, full), body)
		defaultSupport[full] = art
		entries = append(entries, fmt.Sprintf(`{"path":%q,"sha256":%q}`, full, art.SHA256()))
		return art
	}
	addSup("source/source.json", liveID.Bytes())
	logicRep := addSup("role-reports/logic.md", []byte("logic report"))
	secRep := addSup("role-reports/security.md", []byte("security report\n"))
	var parsedFinal struct {
		Findings []struct {
			ID       string `json:"id"`
			Evidence []struct {
				Current struct {
					Quote string `json:"quote"`
				} `json:"current"`
			} `json:"evidence"`
		} `json:"findings"`
	}
	var rawFindings struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if json.Unmarshal(finalBytes, &parsedFinal) == nil && json.Unmarshal(finalBytes, &rawFindings) == nil {
		for fi, f := range parsedFinal.Findings {
			addSup("excerpts/"+f.ID+".json", rawFindings.Findings[fi])
			for ei, ev := range f.Evidence {
				addSup(fmt.Sprintf("excerpts/%s_%d.md", f.ID, ei+1), []byte(ev.Current.Quote))
			}
		}
	}
	defaultIndexPath := prefix + "/support/index.json"
	defaultIndex := reportArtifact(t, reportPath(t, defaultIndexPath), []byte(`{"schema_version":"mulgae-run-support-index.v5","artifacts":[`+strings.Join(entries, ",")+`]}`))
	defaultSupport[defaultIndexPath] = defaultIndex
	manifestText := strings.Replace(string(manifestBytes), "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", logicRep.SHA256(), 1)
	manifestText = strings.Replace(manifestText, "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", secRep.SHA256(), 1)
	if manifestMutate != nil {
		manifestText = manifestMutate(manifestText)
	}
	if !strings.Contains(manifestText, `"support_index":`) {
		manifestText = reportSupportIndexMutation(defaultIndexPath, defaultIndex.SHA256())(manifestText)
	}
	manifestBytes = []byte(manifestText)
	manifest := reportArtifact(t, manifestPath, manifestBytes)
	snapshot, err := ports.NewCommittedPublicationSnapshot(final, manifest, edge, epoch)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := ports.NewCommittedPublicationObservation(domain.JournalCompleted, domain.ExitIncompleteCoverage, 1, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	store := &reportQueryStore{observation: observation, snapshot: snapshot, auxiliaryArtifacts: defaultSupport}
	service, err := query.NewService(store, reportValidator{}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return run, service, store
}

type reportQueryStore struct {
	observation        ports.PublicationObservation
	snapshot           ports.CommittedPublicationSnapshot
	observationsByRun  map[string]ports.PublicationObservation
	snapshotsByRun     map[string]ports.CommittedPublicationSnapshot
	resolutionsByRun   map[string]ports.PublicationRun
	resolved           ports.PublicationRun
	auxiliaryArtifacts map[string]ports.ImmutablePublicationArtifact
	observeOrder       []string
	resolveCalls       int
	observeCalls       int
	snapshotReads      int
	auxiliaryReads     int
	auxiliaryRequests  []ports.ReadAuxiliaryArtifactRequest
	afterSnapshot      func()
}

func (store *reportQueryStore) ResolveRun(_ context.Context, request ports.ResolvePublicationRunRequest) (ports.PublicationRun, error) {
	store.resolveCalls++
	if resolved, ok := store.resolutionsByRun[request.RunID().String()]; ok {
		return resolved, nil
	}
	if store.resolved.Valid() {
		return store.resolved, nil
	}
	return ports.PublicationRun{}, errors.New("not implemented")
}

func (store *reportQueryStore) ObserveRun(_ context.Context, request ports.ObserveRunRequest) (ports.PublicationObservation, error) {
	store.observeCalls++
	store.observeOrder = append(store.observeOrder, request.Run().RunID().String())
	if observation, ok := store.observationsByRun[request.Run().RunID().String()]; ok {
		return observation, nil
	}
	return store.observation, nil
}

func (store *reportQueryStore) ReadAuxiliaryArtifact(_ context.Context, request ports.ReadAuxiliaryArtifactRequest) (ports.ImmutablePublicationArtifact, error) {
	store.auxiliaryReads++
	store.auxiliaryRequests = append(store.auxiliaryRequests, request)
	if artifact, ok := store.auxiliaryArtifacts[request.Path().String()]; ok {
		return artifact, nil
	}
	return ports.ImmutablePublicationArtifact{}, fs.ErrNotExist
}

func (store *reportQueryStore) ReadCommittedSnapshot(_ context.Context, request ports.ReadCommittedSnapshotRequest) (ports.CommittedPublicationSnapshot, error) {
	store.snapshotReads++
	if store.afterSnapshot != nil {
		store.afterSnapshot()
	}
	if snapshot, ok := store.snapshotsByRun[request.Run().RunID().String()]; ok {
		return snapshot, nil
	}
	return store.snapshot, nil
}

type reportValidator struct{}

func (reportValidator) Validate(context.Context, ports.AssetID, []byte) error { return nil }

func reportPath(t *testing.T, value string) ports.SafeRelativePath {
	t.Helper()
	path, err := ports.NewSafeRelativePath(value)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func reportArtifact(t *testing.T, path ports.SafeRelativePath, value []byte) ports.ImmutablePublicationArtifact {
	t.Helper()
	artifact, err := ports.NewImmutablePublicationArtifact(path, reportSHA(value), value)
	if err != nil {
		t.Fatal(err)
	}
	return artifact
}

func reportSHA(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func reportCurrentExcerptDigest(
	t *testing.T,
	targetSHA256 string,
	side string,
	path string,
	lineStart int,
	lineEnd int,
	excerpt []byte,
) string {
	t.Helper()
	liveID := reportLiveSourceIdentity(t)
	if targetSHA256 == liveID.SHA256() {
		claim, err := evidence.NewLiveClaim(liveID, evidence.Side(side), path, lineStart, lineEnd, string(excerpt))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := claim.ExcerptSHA256(excerpt)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	claim, err := evidence.NewCurrentClaim(evidence.CurrentClaimInput{
		TargetSHA256: targetSHA256,
		Side:         evidence.Side(side),
		Path:         path,
		LineStart:    lineStart,
		LineEnd:      lineEnd,
		Quote:        string(excerpt),
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := claim.ExcerptSHA256(excerpt)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// TestProviderIssueRemediationSeparatesFixableFromRetryable proves the report
// distinguishes a provider that must be fixed from one that merely failed once.
// It reads the coordinator's closed policy, so it stays aligned with the CLI's
// failure hint instead of drifting into its own opinion.
func TestProviderIssueRemediationSeparatesFixableFromRetryable(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		reason review.AttemptCondition
		want   string
	}{
		{review.AttemptConditionLoginRequired, "fix this provider"},
		{review.AttemptConditionAuthentication, "fix this provider"},
		{review.AttemptConditionQuota, "fix this provider"},
		{review.AttemptConditionProviderUnavailable, "may succeed"},
		{review.AttemptConditionProviderTurnFailed, "may succeed"},
		{review.AttemptConditionRateLimit, "may succeed"},
		{review.AttemptConditionProviderTimeout, "may succeed"},
		{review.AttemptConditionProviderOutputMissing, "may succeed"},
		{review.AttemptConditionSemanticContradiction, "may succeed"},
		{review.AttemptConditionInternalInvariant, "not a provider failure"},
		{"not_a_condition", "unknown failure reason"},
	} {
		t.Run(string(test.reason), func(t *testing.T) {
			if got := providerIssueRemediation(string(test.reason)); !strings.Contains(got, test.want) {
				t.Fatalf("providerIssueRemediation(%q) = %q, want it to mention %q", test.reason, got, test.want)
			}
		})
	}
}

func TestRenderV5QualificationBlockedRole(t *testing.T) {
	id, err := ports.ParseAssetID("example:review-artifact.v6.valid.json")
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := builtin.NewCatalog().Read(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	// Live rendering reads a verified query projection and uses ordinary JSON
	// metadata decoding. The strict legacy target shape excludes live_source.
	var final reportFinalDTO
	if err := json.Unmarshal(raw, &final); err != nil {
		t.Fatal(err)
	}
	if final.SchemaVersion != artifactwire.ReviewArtifactV6 || len(final.RoleOutcomes) != 2 {
		t.Fatalf("v5 report lost the selected role roster: %+v", final.RoleOutcomes)
	}
	block, err := coreapp.RoleQualificationBlock(final.RoleOutcomes[1])
	if err != nil || block.Role() != domain.RoleSecurity || block.Instance() != "zcode-security" ||
		block.Reason() != "login_required" || final.RoleOutcomes[1].AttemptID != nil {
		t.Fatalf("report decoded an invalid qualification reason: %+v %v", block, err)
	}
}
