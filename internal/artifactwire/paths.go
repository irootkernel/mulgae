package artifactwire

import (
	"fmt"
	"strings"
)

// Path spelling is lexical only. Callers validate identities, choose kinds and
// construct safe paths; no helper cleans or validates its arguments.
const (
	ManifestPath              = "manifest.json"
	JournalPath               = "publication/journal.json"
	StatusPath                = "status.json"
	SupportIndexPath          = "support/index.json"
	RecoveryManifestPath      = "recovery/manifest.json"
	CompositeSupportPath      = "support/composite.json"
	HaepariLockIntentFilename = "haepari-lock.json"
)

func RunPath(session, run, relative string) string { return session + "/" + run + "/" + relative }
func FinalPath(session, run, review string) string {
	return RunPath(session, run, "review_"+review+".json")
}
func StagedFinalPath(session, run, review string) string {
	return RunPath(session, run, "publication/staged/review_"+review+".json.tmp")
}
func LineageEdgePath(review string) string { return "store/lineage-edges/e_" + review + ".json" }
func EpochPath(epoch uint64) string        { return fmt.Sprintf("store/epochs/epoch_%020d.json", epoch) }
func PromptPath(attempt string, sequence uint64, purpose, suffix string) string {
	return "prompts/" + attempt + "/" + fmt.Sprintf("%03d-%s", sequence, purpose) + suffix
}
func AttemptPath(attempt, member string) string { return "attempts/" + attempt + "/" + member }
func CandidateName(kind string, ordinal int) string {
	return fmt.Sprintf("candidate.%s.%03d.json", kind, ordinal)
}
func InvocationPath(sequence uint64, purpose, stream string) string {
	return "invocations/" + fmt.Sprintf("%03d-%s", sequence, purpose) + "/" + stream + ".raw"
}
func EvidenceExcerptName(finding string, position int) string {
	return fmt.Sprintf("%s_%d.md", finding, position)
}
func FindingName(finding string) string { return finding + ".json" }
func RoleReportPath(role string) string { return "role-reports/" + role + ".md" }
func DiagnosticHaepariLockIntentPath(session, run string) string {
	return "diagnostics/" + session + "/" + run + "/" + HaepariLockIntentFilename
}

func CanonicalExcerptName(name string) bool {
	if strings.Contains(name, "/") || !strings.HasPrefix(name, "F") {
		return false
	}
	stem := strings.TrimPrefix(name, "F")
	if strings.HasSuffix(stem, ".json") {
		return DecimalDigits(strings.TrimSuffix(stem, ".json"), 1)
	}
	finding, position, ok := strings.Cut(stem, "_")
	return ok && strings.HasSuffix(position, ".md") &&
		DecimalDigits(finding, 1) &&
		DecimalDigits(strings.TrimSuffix(position, ".md"), 1)
}

func CanonicalInvocationDirectory(value string) bool {
	sequence, purpose, ok := strings.Cut(value, "-")
	return ok && DecimalIdentifier(sequence, 3) &&
		(purpose == "initial" || purpose == "retry" || purpose == "repair" || purpose == "extract")
}

func DecimalIdentifier(value string, minimumWidth int) bool {
	if len(value) < minimumWidth || value == "" {
		return false
	}
	nonZero := false
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
		nonZero = nonZero || character != '0'
	}
	return nonZero && (value[0] != '0' || len(value) == minimumWidth)
}

func DecimalDigits(value string, minimumWidth int) bool {
	if len(value) < minimumWidth {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		ch := value[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// ClassifyCanonicalRunSupportPath classifies a run-scoped relative path using
// caller-supplied role and attempt-ID predicates.
func ClassifyCanonicalRunSupportPath(
	session, run, value string,
	validRole func(string) bool,
	validAttemptID func(string) bool,
) (string, error) {
	prefix := session + "/" + run + "/"
	if !strings.HasPrefix(value, prefix) {
		return "", fmt.Errorf("artifact path %q is outside the run", value)
	}
	relative := strings.TrimPrefix(value, prefix)
	switch relative {
	case "requirements/input.json":
		return "requirements_input", nil
	case "requirements/support.json":
		return "requirements", nil
	case SelectiveRecoveryPath:
		return "selective_recovery", nil
	case "source/source.json":
		return "live_source", nil
	case CompositeSupportPath:
		return "composite_metadata", nil
	case RecoveryManifestPath:
		return "recovery_manifest", nil
	case "target/target.bytes":
		return "target_bytes", nil
	case "target/target-manifest.json":
		return "target_manifest", nil
	case "target/capture-manifest.json":
		return "capture_manifest", nil
	case "target/captured-review.json":
		return "captured_archive", nil
	case "inputs/artist-brief.md":
		return "artist_brief", nil
	case "inputs/artist-visual-assets.json":
		return "artist_visual_assets", nil
	case SupportIndexPath:
		return "support_index", nil
	}
	if name, ok := strings.CutPrefix(relative, "requirements/items/"); ok {
		if len(name) == 8 && name[0] == '0' && name[1] >= '0' && name[1] <= '9' && name[2] >= '0' && name[2] <= '9' && name[3:] == ".json" {
			return "requirements_content", nil
		}
		return "", fmt.Errorf("requirements content path is not canonical")
	}
	if name, ok := strings.CutPrefix(relative, "support/origins/"); ok {
		if role, hasSuffix := strings.CutSuffix(name, ".json"); hasSuffix && validRole(role) {
			return "live_origin_receipt", nil
		}
		return "", fmt.Errorf("live origin receipt path is not canonical")
	}
	if name, ok := strings.CutPrefix(relative, "evidence/images/sha256-"); ok {
		digest, ext, found := strings.Cut(name, ".")
		if found && isLowerHex64(digest) && (ext == "png" || ext == "jpg" || ext == "webp") {
			return "source_image", nil
		}
		return "", fmt.Errorf("source image path is not canonical")
	}
	if name, ok := strings.CutPrefix(relative, "support/findings/"); ok {
		if strings.HasSuffix(name, ".json") && !strings.Contains(name, "_") && CanonicalExcerptName(name) {
			return "source_finding", nil
		}
		return "", fmt.Errorf("composite finding path is not canonical")
	}
	if name, ok := strings.CutPrefix(relative, "support/sources/"); ok {
		role, rest, found := strings.Cut(name, "/")
		if !found || !validRole(role) || !strings.HasPrefix(rest, "target/") {
			return "", fmt.Errorf("composite capture path is not canonical")
		}
		kind, err := ClassifyCanonicalRunSupportPath(session, run, prefix+rest, validRole, validAttemptID)
		if err != nil || (kind != "capture_manifest" && kind != "captured_archive" && kind != "captured_blob") {
			return "", fmt.Errorf("composite capture path kind is invalid")
		}
		return kind, nil
	}
	if digest, ok := strings.CutPrefix(relative, "recovery/blobs/sha256-"); ok {
		if isLowerHex64(digest) {
			return "recovery_blob", nil
		}
		return "", fmt.Errorf("recovery blob path %q is not canonical", value)
	}
	if name, ok := strings.CutPrefix(relative, "excerpts/"); ok {
		if CanonicalExcerptName(name) {
			return "excerpt", nil
		}
		return "", fmt.Errorf("excerpt path %q is not canonical", value)
	}
	if name, ok := strings.CutPrefix(relative, "attempts/"); ok {
		return classifyAttemptSupportPath(name, validAttemptID)
	}
	if digest, ok := strings.CutPrefix(relative, "target/blobs/sha256-"); ok {
		if isLowerHex64(digest) {
			return "captured_blob", nil
		}
		return "", fmt.Errorf("captured blob path %q is not canonical", value)
	}
	if name, ok := strings.CutPrefix(relative, "prompts/"); ok {
		return classifyPromptSupportPath(name, validAttemptID)
	}
	if name, ok := strings.CutPrefix(relative, "role-reports/"); ok {
		if !strings.Contains(name, "/") && strings.HasSuffix(name, ".md") && validRole(strings.TrimSuffix(name, ".md")) {
			return "role_report", nil
		}
		return "", fmt.Errorf("role report path %q is not canonical", value)
	}
	return "", fmt.Errorf("artifact path %q is not an allowed run-support path", value)
}

func classifyAttemptSupportPath(name string, validAttemptID func(string) bool) (string, error) {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || !validAttemptID(parts[0]) {
		return "", fmt.Errorf("attempt support path %q has an invalid attempt ID", name)
	}
	switch {
	case len(parts) == 2 && parts[1] == "status.json":
		return "attempt_status", nil
	case len(parts) == 2 && parts[1] == "candidate.initial.json":
		return "initial_candidate", nil
	case len(parts) == 2 && strings.HasPrefix(parts[1], "candidate.retry.") && strings.HasSuffix(parts[1], ".json") && DecimalIdentifier(strings.TrimSuffix(strings.TrimPrefix(parts[1], "candidate.retry."), ".json"), 3):
		return "retry_candidate", nil
	case len(parts) == 2 && strings.HasPrefix(parts[1], "candidate.repaired.") && strings.HasSuffix(parts[1], ".json") && DecimalIdentifier(strings.TrimSuffix(strings.TrimPrefix(parts[1], "candidate.repaired."), ".json"), 3):
		return "repaired_candidate", nil
	case len(parts) == 2 && strings.HasPrefix(parts[1], "candidate.extracted.") && strings.HasSuffix(parts[1], ".json") && DecimalIdentifier(strings.TrimSuffix(strings.TrimPrefix(parts[1], "candidate.extracted."), ".json"), 3):
		return "extracted_candidate", nil
	case len(parts) == 4 && parts[1] == "invocations" && CanonicalInvocationDirectory(parts[2]) && parts[3] == "stdout.raw":
		return "invocation_stdout", nil
	case len(parts) == 4 && parts[1] == "invocations" && CanonicalInvocationDirectory(parts[2]) && parts[3] == "stderr.raw":
		return "invocation_stderr", nil
	default:
		return "", fmt.Errorf("attempt support path %q is not canonical", name)
	}
}

func classifyPromptSupportPath(name string, validAttemptID func(string) bool) (string, error) {
	parts := strings.Split(name, "/")
	if len(parts) != 2 || !validAttemptID(parts[0]) {
		return "", fmt.Errorf("prompt support path %q is not canonical", name)
	}
	sequence, suffix, ok := strings.Cut(parts[1], "-")
	if !ok || !DecimalIdentifier(sequence, 3) {
		return "", fmt.Errorf("prompt support path %q is not canonical", name)
	}
	switch suffix {
	case "initial.stdin", "retry.stdin", "repair.stdin", "extract.stdin":
		return "prompt_stdin", nil
	case "initial.manifest.json", "retry.manifest.json", "repair.manifest.json", "extract.manifest.json":
		return "prompt_manifest", nil
	default:
		return "", fmt.Errorf("prompt support path %q is not canonical", name)
	}
}
