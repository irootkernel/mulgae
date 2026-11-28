package export

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

var (
	ErrMalformedProjection = errors.New("malformed verified export projection")
	ErrSecretDetected      = errors.New("secret detected in export projection")

	sha256Pattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	idPatterns    = map[string]*regexp.Regexp{
		"session": regexp.MustCompile(`^s_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
		"run":     regexp.MustCompile(`^r_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
		"review":  regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
		"export":  regexp.MustCompile(`^x_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
	}
	canonicalPathPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	findingIDPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,63}$`)
	absolutePathPattern  = regexp.MustCompile(`(?m)(^|[\s("'])/(?:[^\s"')]+)`)
	secretPattern        = regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?key|secret|token|password|authorization|cookie|x-api-key|client_secret)\s*[:=]\s*[^\s,;]+|\bbearer\s+[a-z0-9._~+/-]+=*|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?-i:(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{20,}))`)
)

func validateProjection(source VerifiedSourceProjection, options BuildOptions) error {
	live := source.LiveSource != nil
	liveComposite := artifactwire.LiveCompositePair(source.Review.SchemaVersion, source.Run.SchemaVersion)
	if liveComposite && !live {
		return fmt.Errorf("%w: missing live composite identity", ErrMalformedProjection)
	}
	if live {
		if !liveComposite && !artifactwire.LiveOrdinaryPair(source.Review.SchemaVersion, source.Run.SchemaVersion) || !source.LiveSource.Identity.Valid() || source.SourceIdentity.SourceTargetSHA256 != "" || source.CurrentIdentity.TargetSHA256 != "" || !liveComposite && source.SourceIdentity.SourceIdentitySHA256 != source.LiveSource.Identity.SHA256() || source.CurrentIdentity.SourceIdentitySHA256 != source.LiveSource.Identity.SHA256() {
			return fmt.Errorf("%w: live selection identity", ErrMalformedProjection)
		}
		if len(source.BinaryEvidence) != len(source.LiveSource.BinaryEvidence) {
			return fmt.Errorf("%w: incomplete selected binary evidence", ErrMalformedProjection)
		}
		for i, image := range source.BinaryEvidence {
			expected := source.LiveSource.BinaryEvidence[i]
			path, err := ports.NewSafeRelativePath(image.Path)
			file, fileErr := ports.NewLiveSourceFile(path, image.Bytes, image.MediaType)
			if err != nil || fileErr != nil || file.SHA256() != image.SHA256 || image.Side != expected.Side || image.Path != expected.Path || image.SHA256 != expected.SHA256 || image.MediaType != expected.MediaType || len(image.Bytes) != expected.ByteLength || !source.LiveSource.Identity.SupportsSide(evidence.Side(image.Side)) {
				return fmt.Errorf("%w: selected binary evidence", ErrMalformedProjection)
			}
			if image.ObservationSHA256 != expected.ObservationSHA256 ||
				liveComposite && !sha256Pattern.MatchString(image.ObservationSHA256) ||
				!liveComposite && image.ObservationSHA256 != "" {
				return fmt.Errorf("%w: binary observation receipt", ErrMalformedProjection)
			}
		}
	} else if artifactwire.LiveReviewFormat(source.Review.SchemaVersion) || artifactwire.LiveManifestFormat(source.Run.SchemaVersion) || source.SourceIdentity.SourceIdentitySHA256 != "" || source.CurrentIdentity.SourceIdentitySHA256 != "" || len(source.BinaryEvidence) != 0 {
		return fmt.Errorf("%w: mixed live and historical projection", ErrMalformedProjection)
	}
	if !idPatterns["session"].MatchString(source.SessionID) || !idPatterns["run"].MatchString(source.RunID) || !idPatterns["review"].MatchString(source.ReviewID) {
		return fmt.Errorf("%w: source identity", ErrMalformedProjection)
	}
	if !idPatterns["export"].MatchString(options.ExportID) || options.CreatedAt.IsZero() {
		return fmt.Errorf("%w: export identity", ErrMalformedProjection)
	}
	if err := validateArtifact(source.RunManifest); err != nil {
		return err
	}
	if err := validateArtifact(source.ReviewArtifact); err != nil {
		return err
	}
	if source.Review.SchemaVersion == "" || source.Run.SchemaVersion == "" || len(source.SchemaVersions) == 0 {
		return fmt.Errorf("%w: schema versions", ErrMalformedProjection)
	}
	if err := validateSourceIdentity(source.SourceIdentity); err != nil {
		return err
	}
	if err := validateCurrentIdentity(source.CurrentIdentity); err != nil {
		return err
	}
	findings := make(map[string]*FindingOrigin, len(source.Findings))
	for _, finding := range source.Findings {
		if !findingIDPattern.MatchString(finding.ID) || !sha256Pattern.MatchString(finding.Fingerprint) {
			return fmt.Errorf("%w: finding", ErrMalformedProjection)
		}
		if _, exists := findings[finding.ID]; exists {
			return fmt.Errorf("%w: duplicate finding", ErrMalformedProjection)
		}
		if liveComposite != (finding.Origin != nil) {
			return fmt.Errorf("%w: finding origin inventory", ErrMalformedProjection)
		}
		if origin := finding.Origin; origin != nil {
			if !idPatterns["session"].MatchString(origin.SessionID) || !idPatterns["run"].MatchString(origin.RunID) ||
				!idPatterns["review"].MatchString(origin.ReviewID) || !findingIDPattern.MatchString(origin.FindingID) ||
				!sha256Pattern.MatchString(origin.SourceSHA256) || !sha256Pattern.MatchString(origin.PublicationReceipt) {
				return fmt.Errorf("%w: finding origin identity", ErrMalformedProjection)
			}
		}
		findings[finding.ID] = finding.Origin
	}
	sourceFindingBound := source.SourceIdentity.FindingID == ""
	for _, item := range source.Evidence {
		identityValid := sha256Pattern.MatchString(item.SourceTargetSHA256) && sha256Pattern.MatchString(item.TargetSHA256) && item.SourceIdentitySHA256 == ""
		if live {
			identityValid = item.SourceTargetSHA256 == "" && item.TargetSHA256 == "" && item.SourceIdentitySHA256 == source.LiveSource.Identity.SHA256() && item.SourceSessionID == source.SessionID && item.SourceRunID == source.RunID && item.SourceReviewID == source.ReviewID && source.LiveSource.Identity.SupportsSide(evidence.Side(item.Side))
		}
		if liveComposite {
			origin := findings[item.FindingID]
			identityValid = origin != nil && item.SourceTargetSHA256 == "" && item.TargetSHA256 == "" &&
				item.SourceSessionID == origin.SessionID && item.SourceRunID == origin.RunID && item.SourceReviewID == origin.ReviewID &&
				item.SourceFindingID == origin.FindingID && item.SourceIdentitySHA256 == origin.SourceSHA256 &&
				item.SourcePublicationReceipt == origin.PublicationReceipt && source.LiveSource.Identity.SupportsSide(evidence.Side(item.Side))
		} else if item.SourcePublicationReceipt != "" {
			identityValid = false
		}
		if !findingIDPattern.MatchString(item.FindingID) || !idPatterns["session"].MatchString(item.SourceSessionID) || !idPatterns["run"].MatchString(item.SourceRunID) || !idPatterns["review"].MatchString(item.SourceReviewID) || !findingIDPattern.MatchString(item.SourceFindingID) || !identityValid || !sha256Pattern.MatchString(item.SourceExcerptSHA256) || !sha256Pattern.MatchString(item.CurrentExcerptSHA256) || !canonicalPathPattern.MatchString(item.Path) || item.LineStart < 1 || item.LineEnd < item.LineStart || !validSide(item.Side) || !validVerification(item.Verification) {
			return fmt.Errorf("%w: evidence", ErrMalformedProjection)
		}
		if _, exists := findings[item.FindingID]; !exists {
			return fmt.Errorf("%w: evidence references unknown finding", ErrMalformedProjection)
		}
		if item.SourceSessionID == source.SourceIdentity.SessionID && item.SourceRunID == source.SourceIdentity.RunID && item.SourceReviewID == source.SourceIdentity.ReviewID && item.SourceFindingID == source.SourceIdentity.FindingID && item.SourceTargetSHA256 == source.SourceIdentity.SourceTargetSHA256 && item.SourceIdentitySHA256 == source.SourceIdentity.SourceIdentitySHA256 && item.SourceExcerptSHA256 == source.SourceIdentity.SourceExcerptSHA256 {
			sourceFindingBound = true
		}
	}
	if !sourceFindingBound {
		return fmt.Errorf("%w: source identity does not bind exported evidence", ErrMalformedProjection)
	}
	if liveComposite && len(source.Evidence) == 0 && source.SourceIdentity != (SourceIdentity{
		SessionID: source.SessionID, RunID: source.RunID, ReviewID: source.ReviewID, SourceIdentitySHA256: source.LiveSource.Identity.SHA256(),
	}) {
		return fmt.Errorf("%w: empty composite source summary", ErrMalformedProjection)
	}
	compositeWithoutEvidence := (source.Review.SchemaVersion == artifactwire.CompositeReviewArtifactV1 || source.Review.SchemaVersion == artifactwire.CompositeReviewArtifactV2) &&
		(source.Run.SchemaVersion == artifactwire.CompositeRunManifestV1 || source.Run.SchemaVersion == artifactwire.CompositeRunManifestV2) &&
		source.Review.CoverageStatus == string(domain.CoverageComplete) && len(source.Evidence) == 0 &&
		source.SourceIdentity == (SourceIdentity{SessionID: source.SessionID, RunID: source.RunID, ReviewID: source.ReviewID, SourceTargetSHA256: source.CurrentIdentity.TargetSHA256}) &&
		source.CurrentIdentity == (CurrentIdentity{TargetSHA256: source.SourceIdentity.SourceTargetSHA256})
	if source.SourceIdentity.FindingID == "" && len(source.Findings) != 0 && !compositeWithoutEvidence {
		return fmt.Errorf("%w: findings require source finding identity", ErrMalformedProjection)
	}
	return nil
}

func validateArtifact(ref ImmutableArtifactRef) error {
	if !canonicalPathPattern.MatchString(ref.ArtifactPath) || !sha256Pattern.MatchString(ref.SHA256) {
		return fmt.Errorf("%w: immutable artifact reference", ErrMalformedProjection)
	}
	return nil
}

func validateSourceIdentity(identity SourceIdentity) error {
	if !idPatterns["session"].MatchString(identity.SessionID) || !idPatterns["run"].MatchString(identity.RunID) || !idPatterns["review"].MatchString(identity.ReviewID) || !validExportIdentityDigest(identity.SourceTargetSHA256, identity.SourceIdentitySHA256) {
		return fmt.Errorf("%w: source identity", ErrMalformedProjection)
	}
	findingPresent := identity.FindingID != ""
	excerptPresent := identity.SourceExcerptSHA256 != ""
	if findingPresent != excerptPresent {
		return fmt.Errorf("%w: source finding and excerpt identity must be present together", ErrMalformedProjection)
	}
	if findingPresent && !findingIDPattern.MatchString(identity.FindingID) {
		return fmt.Errorf("%w: source identity", ErrMalformedProjection)
	}
	if excerptPresent && !sha256Pattern.MatchString(identity.SourceExcerptSHA256) {
		return fmt.Errorf("%w: source identity", ErrMalformedProjection)
	}
	return nil
}

func validateCurrentIdentity(identity CurrentIdentity) error {
	if !validExportIdentityDigest(identity.TargetSHA256, identity.SourceIdentitySHA256) {
		return fmt.Errorf("%w: current identity", ErrMalformedProjection)
	}
	detailsPresent := identity.CurrentExcerptSHA256 != "" || identity.Path != "" || identity.Side != "" ||
		identity.LineStart != 0 || identity.LineEnd != 0 || identity.Verification != ""
	if !detailsPresent {
		return nil
	}
	if !sha256Pattern.MatchString(identity.CurrentExcerptSHA256) ||
		!canonicalPathPattern.MatchString(identity.Path) ||
		identity.LineStart < 1 || identity.LineEnd < identity.LineStart ||
		!validSide(identity.Side) || !validVerification(identity.Verification) {
		return fmt.Errorf("%w: current identity", ErrMalformedProjection)
	}
	return nil
}

func validExportIdentityDigest(captured, live string) bool {
	return sha256Pattern.MatchString(captured) && live == "" || captured == "" && sha256Pattern.MatchString(live)
}

func validSide(value string) bool {
	return value == "base" || value == "head" || value == "worktree" || value == "index"
}
func validVerification(value string) bool {
	switch value {
	case "claimed", "verified", "stale", "invalid", "unverifiable":
		return true
	}
	return false
}

func redactText(value string) (string, error) {
	if secretPattern.MatchString(value) {
		return "", secretDetectedFailure()
	}
	return absolutePathPattern.ReplaceAllStringFunc(value, func(match string) string {
		prefix := ""
		if strings.HasPrefix(match, " ") || strings.HasPrefix(match, "(") || strings.HasPrefix(match, "\"") || strings.HasPrefix(match, "'") {
			prefix = match[:1]
		}
		return prefix + "[redacted-path]"
	}), nil
}

func secretDetectedFailure() error {
	failure, err := domain.NewFailure("export.redact", domain.FailureSecurityPolicy, "secret_detected", ErrSecretDetected)
	if err != nil {
		panic(err)
	}
	return failure
}
