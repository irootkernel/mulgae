package query

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/strictjson"
)

const (
	InspectionReceiptVersion              = "mulgae-publication-receipt.v1"
	LiveInspectionReceiptVersion          = "mulgae-publication-receipt.v2"
	LiveCompositeInspectionReceiptVersion = "mulgae-publication-receipt.v3"
	FindingCursorVersion                  = "mulgae-finding-cursor.v1"
	DefaultFindingPageSize                = 100
	MaxFindingPageSize                    = 1000
	MaxVerifiedContentChunkBytes          = 16 * 1024
)

type ReadContractError string

func (err ReadContractError) Error() string { return string(err) }

const (
	ErrPublicationReceiptMismatch ReadContractError = "publication_receipt_mismatch"
	ErrCursorInvalid              ReadContractError = "cursor_invalid"
	ErrCursorMismatch             ReadContractError = "cursor_mismatch"
	ErrContentDigestMismatch      ReadContractError = "content_digest_mismatch"
	ErrReadContinuationIncomplete ReadContractError = "read_continuation_incomplete"
)

// InspectionReceipt binds one already verified publication and its support.
// Construction does not read storage or confer publication authority. The query
// service must verify and reobserve the complete P2 snapshot before returning it.
type InspectionReceipt struct {
	SchemaVersion        string `json:"schema_version"`
	ProjectBinding       string `json:"project_binding"`
	SessionID            string `json:"session_id"`
	RunID                string `json:"run_id"`
	ReviewID             string `json:"review_id"`
	RunType              string `json:"run_type"`
	TargetSHA256         string `json:"target_sha256,omitempty"`
	SourceIdentitySHA256 string `json:"source_identity_sha256,omitempty"`
	FinalSHA256          string `json:"final_sha256"`
	ManifestSHA256       string `json:"manifest_sha256"`
	SupportSHA256        string `json:"support_sha256"`
	LineageSHA256        string `json:"lineage_sha256"`
	Epoch                uint64 `json:"epoch"`
	CaptureIdentity      string `json:"capture_identity"`
	CaptureAvailability  string `json:"capture_availability"`
}

func DecodeInspectionReceipt(data []byte) (InspectionReceipt, error) {
	var receipt InspectionReceipt
	if err := decodeStrictDTO(data, &receipt); err != nil {
		return InspectionReceipt{}, fmt.Errorf("publication receipt: invalid JSON")
	}
	if _, err := receipt.Identity(); err != nil {
		return InspectionReceipt{}, err
	}
	canonical, err := json.Marshal(receipt)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, data) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return InspectionReceipt{}, fmt.Errorf("publication receipt: noncanonical encoding")
	}
	return receipt, nil
}

func (receipt InspectionReceipt) Identity() (domain.PublicationReceipt, error) {
	invalid := func() (domain.PublicationReceipt, error) {
		return domain.PublicationReceipt{}, fmt.Errorf("publication receipt: invalid verified identity")
	}
	composite := receipt.SchemaVersion == LiveCompositeInspectionReceiptVersion
	live := receipt.SchemaVersion == LiveInspectionReceiptVersion || composite
	if !live && receipt.SchemaVersion != InspectionReceiptVersion || receipt.Epoch == 0 {
		return invalid()
	}
	if _, err := domain.ParseSessionID(receipt.SessionID); err != nil {
		return invalid()
	}
	if _, err := domain.ParseRunID(receipt.RunID); err != nil {
		return invalid()
	}
	if _, err := domain.ParseReviewID(receipt.ReviewID); err != nil {
		return invalid()
	}
	if !domain.RunType(receipt.RunType).Valid() {
		return invalid()
	}
	identityDigest := receipt.TargetSHA256
	if live {
		expected := domain.RunTypeReview
		if composite {
			expected = domain.RunTypeComposite
		}
		if receipt.TargetSHA256 != "" || receipt.RunType != string(expected) || receipt.CaptureIdentity != "" || receipt.CaptureAvailability != "not_captured" {
			return invalid()
		}
		identityDigest = receipt.SourceIdentitySHA256
	} else if receipt.SourceIdentitySHA256 != "" {
		return invalid()
	}
	for _, digest := range []string{receipt.ProjectBinding, identityDigest, receipt.FinalSHA256, receipt.ManifestSHA256, receipt.SupportSHA256} {
		if !readDigestValid(digest) {
			return invalid()
		}
	}
	if receipt.LineageSHA256 != "" && !readDigestValid(receipt.LineageSHA256) {
		return invalid()
	}
	switch receipt.CaptureAvailability {
	case "verified":
		if !readDigestValid(receipt.CaptureIdentity) {
			return invalid()
		}
	case "capture_identity_unavailable":
		if receipt.CaptureIdentity != "" {
			return invalid()
		}
	case "not_captured":
		if !live || receipt.CaptureIdentity != "" {
			return invalid()
		}
	default:
		return invalid()
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return domain.PublicationReceipt{}, err
	}
	return domain.ParsePublicationReceipt(readContractDigest(receipt.SchemaVersion, data))
}

// FindingPageScope contains every selector whose change invalidates a cursor.
// Limit is bound too: changing a page size starts a new explicit query.
type FindingPageScope struct {
	ProjectBinding     string `json:"project_binding"`
	PublicationReceipt string `json:"publication_receipt"`
	RunID              string `json:"run_id"`
	QueryKind          string `json:"query_kind"`
	MinimumSeverity    string `json:"minimum_severity"`
	Limit              int    `json:"limit"`
}

func (scope FindingPageScope) Validate() error {
	if !readDigestValid(scope.ProjectBinding) || !readDigestValid(scope.PublicationReceipt) || scope.Limit < 1 || scope.Limit > MaxFindingPageSize {
		return ErrCursorInvalid
	}
	if _, err := domain.ParseRunID(scope.RunID); err != nil {
		return ErrCursorInvalid
	}
	if scope.QueryKind != "inspect" && scope.QueryKind != "findings" {
		return ErrCursorInvalid
	}
	// Preserve the existing severity floor rather than silently relabeling info.
	if scope.MinimumSeverity != "low" && scope.MinimumSeverity != "medium" && scope.MinimumSeverity != "high" && scope.MinimumSeverity != "critical" && scope.MinimumSeverity != "blocker" {
		return ErrCursorInvalid
	}
	return nil
}

type findingCursor struct {
	SchemaVersion string           `json:"schema_version"`
	Scope         FindingPageScope `json:"scope"`
	Offset        uint64           `json:"offset"`
}

// EncodeFindingCursor is an integrity envelope, not a secret or authorization
// token. Consumers still verify the named publication and query on every page.
func EncodeFindingCursor(scope FindingPageScope, offset uint64) (string, error) {
	if err := scope.Validate(); err != nil {
		return "", err
	}
	if offset == 0 || offset%uint64(scope.Limit) != 0 {
		return "", ErrCursorInvalid
	}
	data, err := json.Marshal(findingCursor{FindingCursorVersion, scope, offset})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data) + "." + strings.TrimPrefix(readContractDigest(FindingCursorVersion, data), "sha256:"), nil
}

func DecodeFindingCursor(value string, expected FindingPageScope) (uint64, error) {
	if err := expected.Validate(); err != nil {
		return 0, err
	}
	if len(value) > 4096 {
		return 0, ErrCursorInvalid
	}
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return 0, ErrCursorInvalid
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != parts[0] || readContractDigest(FindingCursorVersion, data) != "sha256:"+parts[1] {
		return 0, ErrCursorInvalid
	}
	var cursor findingCursor
	if err := decodeStrictDTO(data, &cursor); err != nil || cursor.SchemaVersion != FindingCursorVersion || cursor.Scope.Validate() != nil || cursor.Offset == 0 {
		return 0, ErrCursorInvalid
	}
	canonical, err := json.Marshal(cursor)
	if err != nil || !bytes.Equal(data, canonical) || cursor.Offset%uint64(cursor.Scope.Limit) != 0 {
		return 0, ErrCursorInvalid
	}
	if cursor.Scope != expected {
		return 0, ErrCursorMismatch
	}
	return cursor.Offset, nil
}

func FindingPageLimit(value int) (int, error) {
	if value == 0 {
		return DefaultFindingPageSize, nil
	}
	if value < 1 || value > MaxFindingPageSize {
		return 0, ErrCursorInvalid
	}
	return value, nil
}

// ContentContinuation validates an exact byte-offset continuation. The service
// additionally checks an issued boundary, total size, and the observed identities.
// No total-content ceiling is derived from the per-response chunk bound.
type ContentContinuation struct {
	Offset             int64
	PublicationReceipt string
	ContentSHA256      string
}

func (continuation ContentContinuation) Validate() error {
	if continuation.Offset < 0 {
		return ErrCursorInvalid
	}
	if continuation.Offset > 0 && (continuation.PublicationReceipt == "" || continuation.ContentSHA256 == "") {
		return ErrReadContinuationIncomplete
	}
	if continuation.PublicationReceipt != "" && !readDigestValid(continuation.PublicationReceipt) {
		return ErrCursorInvalid
	}
	if continuation.ContentSHA256 != "" && !readDigestValid(continuation.ContentSHA256) {
		return ErrCursorInvalid
	}
	return nil
}

func (continuation ContentContinuation) Check(receipt domain.PublicationReceipt, contentSHA256 string) error {
	if err := continuation.Validate(); err != nil {
		return err
	}
	if !receipt.Valid() || (continuation.PublicationReceipt != "" && continuation.PublicationReceipt != receipt.String()) {
		return ErrPublicationReceiptMismatch
	}
	if !readDigestValid(contentSHA256) || (continuation.ContentSHA256 != "" && continuation.ContentSHA256 != contentSHA256) {
		return ErrContentDigestMismatch
	}
	return nil
}

func readContractDigest(version string, data []byte) string {
	sum := sha256.Sum256(append([]byte(version+"\x00"), data...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func readDigestValid(value string) bool {
	_, err := domain.ParsePublicationReceipt(value)
	return err == nil
}

// RunsCursorDomain is the fixed, unversioned domain tag of a runs cursor digest.
const RunsCursorDomain = "mulgae-runs-cursor"

// RunsCursorMaxBytes bounds a runs cursor before any decoding.
const RunsCursorMaxBytes = 4096

const runsCursorVersion = 1

// runsCursorPayload is the closed v1 payload. Field order is the canonical
// encoding order. It holds no path, ref, filter, limit, handle, or error text.
type runsCursorPayload struct {
	V              int     `json:"v"`
	QueryKind      string  `json:"query_kind"`
	ProjectBinding *string `json:"project_binding"`
	LastRunID      string  `json:"last_run_id"`
}

// RunsCursor is a decoded runs keyset position and the binding it was issued for.
type RunsCursor struct {
	projectBinding *string
	lastRunID      domain.RunID
}

// LastRunID returns the run ID of the last row of the page that issued the cursor.
func (cursor RunsCursor) LastRunID() domain.RunID { return cursor.lastRunID }

// EncodeRunsCursor is an integrity envelope, not a secret or an authorization
// token. Every page still reads the current records.
func EncodeRunsCursor(projectBinding *string, lastRunID domain.RunID) (string, error) {
	if projectBinding != nil && !readDigestValid(*projectBinding) {
		return "", ErrCursorInvalid
	}
	if _, err := domain.ParseRunID(lastRunID.String()); err != nil {
		return "", ErrCursorInvalid
	}
	data, err := json.Marshal(runsCursorPayload{V: runsCursorVersion, QueryKind: "runs", ProjectBinding: projectBinding, LastRunID: lastRunID.String()})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data) + "." + strings.TrimPrefix(readContractDigest(RunsCursorDomain, data), "sha256:"), nil
}

// DecodeRunsCursor performs decoder steps 1 to 3 without any I/O: structure
// and digest, then the version alone, then the strict current payload. Step 4,
// the binding comparison, is CheckBinding.
func DecodeRunsCursor(value string) (RunsCursor, error) {
	if value == "" || len(value) > RunsCursorMaxBytes || strings.Count(value, ".") != 1 {
		return RunsCursor{}, ErrCursorInvalid
	}
	encoded, digest, _ := strings.Cut(value, ".")
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != encoded || !lowerHexDigest(digest) ||
		readContractDigest(RunsCursorDomain, data) != "sha256:"+digest {
		return RunsCursor{}, ErrCursorInvalid
	}
	var members map[string]json.RawMessage
	if err := strictjson.DecodeObject(data, &members); err != nil {
		return RunsCursor{}, ErrCursorInvalid
	}
	version, present := members["v"]
	if !present || !jsonIntegerToken(version) {
		return RunsCursor{}, ErrCursorInvalid
	}
	if string(version) != "1" {
		return RunsCursor{}, ErrCursorMismatch
	}
	var payload runsCursorPayload
	if err := strictjson.DecodeObject(data, &payload); err != nil {
		return RunsCursor{}, ErrCursorInvalid
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, data) || payload.QueryKind != "runs" ||
		payload.ProjectBinding != nil && !readDigestValid(*payload.ProjectBinding) {
		return RunsCursor{}, ErrCursorInvalid
	}
	lastRunID, err := domain.ParseRunID(payload.LastRunID)
	if err != nil {
		return RunsCursor{}, ErrCursorInvalid
	}
	return RunsCursor{projectBinding: payload.ProjectBinding, lastRunID: lastRunID}, nil
}

// CheckBinding is decoder step 4: a cursor issued for another binding, digest
// against digest or null against digest, is cursor_mismatch.
func (cursor RunsCursor) CheckBinding(projectBinding *string) error {
	if (cursor.projectBinding == nil) != (projectBinding == nil) ||
		cursor.projectBinding != nil && *cursor.projectBinding != *projectBinding {
		return ErrCursorMismatch
	}
	return nil
}

func lowerHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if !(value[index] >= '0' && value[index] <= '9' || value[index] >= 'a' && value[index] <= 'f') {
			return false
		}
	}
	return true
}

// jsonIntegerToken accepts -?(0|[1-9][0-9]*) exactly, of any size.
func jsonIntegerToken(raw json.RawMessage) bool {
	value := strings.TrimPrefix(string(raw), "-")
	if value == "" || value[0] == '0' && len(value) != 1 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}
