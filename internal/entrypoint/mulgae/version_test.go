//go:build darwin && arm64

package mulgae

import (
	"bytes"
	"testing"
)

func TestVersionOutputDoesNotRequireProjectOrReleaseMetadata(t *testing.T) {
	var stdout, stderr bytes.Buffer
	handled, exitCode := HandleVersion([]string{"--version"}, &stdout, &stderr, "mulgae", "(devel)")
	if !handled || exitCode != 0 || stdout.String() != "mulgae (devel)\n" || stderr.Len() != 0 {
		t.Fatalf("version result = handled:%t exit:%d stdout:%q stderr:%q", handled, exitCode, stdout.String(), stderr.String())
	}

	stdout.Reset()
	handled, exitCode = HandleVersion([]string{"version", "--json"}, &stdout, &stderr, "mulgae", "(devel)")
	if !handled || exitCode != 0 {
		t.Fatalf("JSON version result = handled:%t exit:%d stderr:%q", handled, exitCode, stderr.String())
	}
	if stdout.String() != versionHandshakeJSON {
		t.Fatalf("JSON version = %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	handled, exitCode = HandleVersion([]string{"version", "--output", "json"}, &stdout, &stderr, "mulgae", "(devel)")
	if !handled || exitCode != 2 || stdout.Len() != 0 ||
		stderr.String() != "mulgae: usage: mulgae version [--json]\n" {
		t.Fatalf("legacy JSON version result = handled:%t exit:%d stdout:%q stderr:%q", handled, exitCode, stdout.String(), stderr.String())
	}
}

// versionHandshakeJSON is the exact version --json document: name and version
// keep their values, and read_schemas and errors publish the observation reads
// and the static error table.
const versionHandshakeJSON = `{"name":"mulgae","version":"(devel)","read_schemas":[` +
	`{"command":"runs list","schema":"mulgae.runs-list/v1","class":"read","target":"project","remote":true,"local_effects":["lock"]},` +
	`{"command":"status","schema":"mulgae.run-status/v1","class":"read","target":"project","remote":true,"local_effects":["lock"]},` +
	`{"command":"inspect","schema":"mulgae.review-inspection/v1","class":"read","target":"project","remote":true,"local_effects":["lock"]},` +
	`{"command":"findings","schema":"mulgae.review-findings/v1","class":"read","target":"project","remote":true,"local_effects":["lock"]},` +
	`{"command":"read-finding","schema":"mulgae.finding-content/v1","class":"read","target":"project","remote":false,"local_effects":["lock"]},` +
	`{"command":"read-report","schema":"mulgae.report-content/v1","class":"read","target":"project","remote":false,"local_effects":["lock"]},` +
	`{"command":"context","schema":"mulgae.project-context/v1","class":"read","target":"project","remote":true}],"errors":[` +
	`{"code":"invalid_command_usage","exit_code":2,"action_class":"fix_request","retryable":false},` +
	`{"code":"cursor_invalid","exit_code":2,"action_class":"fix_request","retryable":false},` +
	`{"code":"cursor_mismatch","exit_code":2,"action_class":"refresh","retryable":false},` +
	`{"code":"read_continuation_incomplete","exit_code":2,"action_class":"fix_request","retryable":false},` +
	`{"code":"publication_receipt_mismatch","exit_code":2,"action_class":"refresh","retryable":false},` +
	`{"code":"content_digest_mismatch","exit_code":2,"action_class":"refresh","retryable":false},` +
	`{"code":"project_binding_mismatch","exit_code":2,"action_class":"refresh","retryable":false},` +
	`{"code":"configuration_rejected","exit_code":2,"action_class":"fix_request","retryable":false},` +
	`{"code":"artifact_unavailable","exit_code":7,"action_class":"unavailable","retryable":false},` +
	`{"code":"retired_provider_artifact","exit_code":7,"action_class":"operator_repair","retryable":false},` +
	`{"code":"unsafe_source","exit_code":8,"action_class":"operator_repair","retryable":false},` +
	`{"code":"security_rejected","exit_code":8,"action_class":"operator_repair","retryable":false},` +
	`{"code":"request_cancelled","exit_code":9,"action_class":"retry","retryable":true},` +
	`{"code":"internal_failure","exit_code":10,"action_class":"operator_repair","retryable":false}]}` + "\n"
