package jsonschema

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestInitMutationEnvelopeRequiresExactOutcomeTuple(t *testing.T) {
	validator := newBuiltinValidator(t)
	schemaID := mustAssetID(t, "https://mulgae.local/schemas/mulgae-command-result.v27.schema.json")
	envelope := readAssetJSON(t, "examples/command-result.v27.valid.json").(map[string]any)
	envelope["exit"] = map[string]any{"code": 8, "kind": "security"}
	envelope["reasons"] = []any{map[string]any{
		"category": "security", "code": "config_locality_drifted", "message": "The project-local Mulgae configuration failed locality admission.", "retryable": false, "artifact_uri": nil,
	}}
	result := envelope["result"].(map[string]any)
	result["kind"] = "initialization_failed"
	result["write_state"] = "installed_unconfirmed"
	result["committed"] = false
	result["destination_state"] = "present"

	validate := func(value map[string]any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return validator.Validate(context.Background(), schemaID, raw)
	}
	if err := validate(envelope); err != nil {
		t.Fatalf("valid init mutation envelope rejected: %v", err)
	}
	envelope["exit"] = map[string]any{"code": 2, "kind": "usage"}
	envelope["reasons"] = []any{map[string]any{
		"category": "configuration", "code": "init_destination_exists", "message": "The project-local Mulgae configuration already exists.", "retryable": false, "artifact_uri": nil,
	}}
	if err := validate(envelope); err == nil {
		t.Fatal("contradictory init mutation envelope was accepted")
	}
	result["kind"], result["write_state"], result["committed"] = "initialized", "committed", true
	envelope["exit"] = map[string]any{"code": 7, "kind": "artifact"}
	envelope["reasons"] = []any{map[string]any{
		"category": "artifact", "code": "init_result_delivery_failed", "message": "The init result could not be delivered after commit.", "retryable": true, "artifact_uri": nil,
	}}
	if err := validate(envelope); err != nil {
		t.Fatalf("valid init delivery-failure envelope rejected: %v", err)
	}
	envelope["exit"] = map[string]any{"code": 0, "kind": "success"}
	envelope["reasons"] = []any{}
	if err := validate(envelope); err != nil {
		t.Fatalf("valid committed init success envelope rejected: %v", err)
	}
}

func TestCommandResultV27AvailableRecoveryRequiresCoherentStatusTuple(t *testing.T) {
	validator := newBuiltinValidator(t)
	schemaID := mustAssetID(t, "https://mulgae.local/schemas/mulgae-command-result.v27.schema.json")
	base := map[string]any{
		"schema_version": "mulgae-command-result.v27",
		"command":        "status",
		"request": map[string]any{
			"request_id":    "i_019f596a-cf80-7c67-b265-f37053d51ccf",
			"command":       "status",
			"run_id":        "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
			"output_format": "json",
		},
		"completed_at": "2026-09-04T06:00:00Z",
		"exit":         map[string]any{"code": 0, "kind": "success"},
		"reasons":      []any{},
		"result": map[string]any{
			"kind":               "status_read",
			"run_id":             "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
			"run_state":          "failed",
			"publication_status": "not_published",
			"recovery_action":    "resume_collection",
			"final_artifact_uri": nil,
			"failed_run_recovery": map[string]any{
				"available":          true,
				"source_kind":        "failed_run_recovery",
				"run_id":             "r_019f596a-cfe4-7c9c-b82e-7149158243ba",
				"manifest_sha256":    "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
				"accepted_roles":     []any{"logic"},
				"retry_attempts":     []any{map[string]any{"role": "security", "attempt_id": "a_019f596a-d048-79e7-b2b7-59822f012273"}},
				"unavailable_reason": nil,
			},
			"diagnostic_summary": map[string]any{
				"invariant_id": "provider_execution_observation_rejected", "component": "provider_registry", "phase": "provider_observation",
				"protocol_terminal": "failed", "provider_session_fingerprint": "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
			},
		},
	}
	validate := func(value map[string]any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return validator.Validate(context.Background(), schemaID, raw)
	}
	for _, runState := range []string{"failed", "cancelled"} {
		envelope := cloneJSONMap(t, base)
		envelope["result"].(map[string]any)["run_state"] = runState
		if err := validate(envelope); err != nil {
			t.Fatalf("available %s recovery envelope rejected: %v", runState, err)
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "staged publication",
			mutate: func(envelope map[string]any) {
				result := envelope["result"].(map[string]any)
				result["publication_status"] = "staged"
				result["recovery_action"] = "install_staged_final"
			},
		},
		{
			name: "completed state",
			mutate: func(envelope map[string]any) {
				envelope["result"].(map[string]any)["run_state"] = "completed"
			},
		},
		{
			name: "empty retry attempts",
			mutate: func(envelope map[string]any) {
				envelope["result"].(map[string]any)["failed_run_recovery"].(map[string]any)["retry_attempts"] = []any{}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			envelope := cloneJSONMap(t, base)
			test.mutate(envelope)
			if err := validate(envelope); err == nil {
				t.Fatal("incoherent available recovery envelope was accepted")
			}
		})
	}
	for _, test := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "unknown summary field", mutate: func(summary map[string]any) { summary["provider_session_id"] = "private" }},
		{name: "invalid summary fingerprint", mutate: func(summary map[string]any) { summary["provider_session_fingerprint"] = "sha256:ABC" }},
		{name: "invalid summary terminal", mutate: func(summary map[string]any) { summary["protocol_terminal"] = "cancelled" }},
		{name: "invalid summary component", mutate: func(summary map[string]any) { summary["component"] = "Provider Registry" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			envelope := cloneJSONMap(t, base)
			test.mutate(envelope["result"].(map[string]any)["diagnostic_summary"].(map[string]any))
			if err := validate(envelope); err == nil {
				t.Fatal("invalid diagnostic summary was accepted")
			}
		})
	}
}

func cloneJSONMap(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var clone map[string]any
	if err := json.Unmarshal(raw, &clone); err != nil {
		t.Fatal(err)
	}
	return clone
}

type schemaExamplePair struct {
	schemaID  string
	exampleID string
}

var authoritativePairs = []schemaExamplePair{
	{"https://mulgae.local/schemas/mulgae-clean-plan.v1.schema.json", "example:clean-plan.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-command-result.v27.schema.json", "example:command-result.v27.valid.json"},
	{"https://mulgae.local/schemas/mulgae-composite-review-artifact.v3.schema.json", "example:composite-review-artifact.v3.valid.json"},
	{"https://mulgae.local/schemas/mulgae-composite-run-manifest.v4.schema.json", "example:composite-run-manifest.v4.valid.json"},
	{"https://mulgae.local/schemas/mulgae-doctor-result.v9.schema.json", "example:doctor-result.v9.valid.json"},
	{"https://mulgae.local/schemas/mulgae-error.v1.schema.json", "example:error.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-export-manifest.v2.schema.json", "example:export-manifest.v2.valid.json"},
	{"https://mulgae.local/schemas/mulgae-file-catalog.v1.schema.json", "example:file-catalog.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-finding-content.v1.schema.json", "example:finding-content.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-finding-cursor.v1.schema.json", "example:finding-cursor.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-mcp-tool-result.v1.schema.json", "example:mcp-tool-result.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-platform-contract-evidence.v1.schema.json", "example:platform-contract-evidence.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-project-context.v1.schema.json", "example:project-context.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-contract-evidence.v4.schema.json", "example:provider-contract-evidence.v4.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-heartbeat-result.v6.schema.json", "example:provider-heartbeat-result.v6.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-requirements.v1.schema.json", "example:provider-requirements.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-review-output.v1.schema.json", "example:provider-review-output.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-review-output.v2.schema.json", "example:provider-review-output.v2.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-review-output.v3.schema.json", "example:provider-review-output.v3.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-review-wire.v1.schema.json", "example:provider-review-wire.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-provider-review-wire.v2.schema.json", "example:provider-review-wire.v2.valid.json"},
	{"https://mulgae.local/schemas/mulgae-publication-receipt.v2.schema.json", "example:publication-receipt.v2.valid.json"},
	{"https://mulgae.local/schemas/mulgae-publication-receipt.v3.schema.json", "example:publication-receipt.v3.valid.json"},
	{"https://mulgae.local/schemas/mulgae-repair-patch.v1.schema.json", "example:repair-patch.json"},
	{"https://mulgae.local/schemas/mulgae-report-content.v1.schema.json", "example:report-content.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-requirement-content.v1.schema.json", "example:requirement-content.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-requirements-cursor.v1.schema.json", "example:requirements-cursor.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-requirements-input.v1.schema.json", "example:requirements-input.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-requirements-read.v1.schema.json", "example:requirements-read.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-requirements-read.v2.schema.json", "example:requirements-read.v2.valid.json"},
	{"https://mulgae.local/schemas/mulgae-requirements-support.v1.schema.json", "example:requirements-support.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-review-artifact.v6.schema.json", "example:review-artifact.v6.valid.json"},
	{"https://mulgae.local/schemas/mulgae-review-findings.v1.schema.json", "example:review-findings.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-review-inspection.v1.schema.json", "example:review-inspection.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-review-preflight.v14.schema.json", "example:review-preflight.v14.valid.json"},
	{"https://mulgae.local/schemas/mulgae-run-manifest.v7.schema.json", "example:run-manifest.v7.valid.json"},
	{"https://mulgae.local/schemas/mulgae-run-status.v1.schema.json", "example:run-status.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-run-support-index.v5.schema.json", "example:run-support-index.v5.valid.json"},
	{"https://mulgae.local/schemas/mulgae-run-support-index.v6.schema.json", "example:run-support-index.v6.valid.json"},
	{"https://mulgae.local/schemas/mulgae-runs-list.v1.schema.json", "example:runs-list.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-runtime-run-status.v5.schema.json", "example:runtime-run-status.v5.valid.json"},
	{"https://mulgae.local/schemas/mulgae-selective-recovery.v1.schema.json", "example:selective-recovery.v1.valid.json"},
	{"https://mulgae.local/schemas/mulgae-selective-recovery.v2.schema.json", "example:selective-recovery.v2.valid.json"},
	{"https://mulgae.local/schemas/mulgae-version-handshake.v1.schema.json", "example:version-handshake.v1.valid.json"},
}

func TestValidatorAcceptsExactAuthoritativePairs(t *testing.T) {
	if got := len(authoritativePairs); got != authoritativePairCount {
		t.Fatalf("authoritative pair count = %d, want %d", got, authoritativePairCount)
	}
	validator := newBuiltinValidator(t)
	if got := len(validator.pairs); got != authoritativePairCount {
		t.Fatalf("validated pair count = %d, want %d", got, authoritativePairCount)
	}
	if got := len(validator.examples); got != authoritativePairCount {
		t.Fatalf("validated JSON example count = %d, want %d", got, authoritativePairCount)
	}
	ctx := context.Background()
	for _, pair := range authoritativePairs {
		pair := pair
		t.Run(pair.schemaID, func(t *testing.T) {
			if err := validator.ValidatePair(ctx, mustAssetID(t, pair.schemaID), mustAssetID(t, pair.exampleID)); err != nil {
				t.Fatalf("ValidatePair(%q, %q): %v", pair.schemaID, pair.exampleID, err)
			}
		})
	}
}

func TestValidatorRejectsEverySwappedAndOrphanPair(t *testing.T) {
	validator := newBuiltinValidator(t)
	ctx := context.Background()
	for schemaIndex, schemaPair := range authoritativePairs {
		schemaID := mustAssetID(t, schemaPair.schemaID)
		for exampleIndex, examplePair := range authoritativePairs {
			if schemaIndex == exampleIndex {
				continue
			}
			if err := validator.ValidatePair(ctx, schemaID, mustAssetID(t, examplePair.exampleID)); err == nil {
				t.Errorf("ValidatePair(%q, %q) accepted swapped example", schemaPair.schemaID, examplePair.exampleID)
			}
		}
		if err := validator.ValidatePair(ctx, schemaID, mustAssetID(t, "example:orphan.valid.json")); err == nil {
			t.Errorf("ValidatePair(%q, orphan) accepted an unknown example", schemaPair.schemaID)
		}
		if err := validator.ValidatePair(ctx, schemaID, schemaID); err == nil {
			t.Errorf("ValidatePair(%q, schema ID) accepted a non-example asset", schemaPair.schemaID)
		}
	}
}

func TestBuildPairsRejectsPairPathThatDisagreesWithSchemaID(t *testing.T) {
	examples, schemaSources := builtinPairInputs(t)
	g0 := examples[fileCatalogExampleID]
	mutated := bytes.Replace(
		g0.raw,
		[]byte(`"pair": "sot/schemas/mulgae-clean-plan.v1.schema.json"`),
		[]byte(`"pair": "sot/schemas/mulgae-command-result.v27.schema.json"`),
		1,
	)
	if bytes.Equal(mutated, g0.raw) {
		t.Fatal("test mutation did not change the G0 catalog")
	}
	g0.raw = mutated
	examples[fileCatalogExampleID] = g0

	if _, err := buildPairs(examples, schemaSources); err == nil {
		t.Fatal("buildPairs accepted a pair path that disagrees with schema_id")
	}
}

func TestBuildPairsRejectsDuplicateExampleTarget(t *testing.T) {
	examples, schemaSources := builtinPairInputs(t)
	g0 := examples[fileCatalogExampleID]
	mutated := bytes.Replace(
		g0.raw,
		[]byte(`"path": "sot/examples/command-result.v27.valid.json"`),
		[]byte(`"path": "sot/examples/clean-plan.v1.valid.json"`),
		1,
	)
	if bytes.Equal(mutated, g0.raw) {
		t.Fatal("test mutation did not change the G0 catalog")
	}
	g0.raw = mutated
	examples[fileCatalogExampleID] = g0

	if _, err := buildPairs(examples, schemaSources); err == nil {
		t.Fatal("buildPairs accepted a duplicate example target")
	}
}

func TestBuildPairsRejectsReverseAndCardinalityViolations(t *testing.T) {
	baseExamples, baseSchemas := builtinPairInputs(t)
	cleanPair := []byte(`"pair": "sot/examples/clean-plan.v1.valid.json"`)
	commandPair := []byte(`"pair": "sot/examples/command-result.v27.valid.json"`)

	tests := []struct {
		name   string
		mutate func(map[string]catalogExample, map[string]string)
	}{
		{
			name: "missing reverse pair",
			mutate: func(examples map[string]catalogExample, _ map[string]string) {
				mutateG0Raw(t, examples, cleanPair, []byte(`"pair": null`))
			},
		},
		{
			name: "duplicate reverse target",
			mutate: func(examples map[string]catalogExample, _ map[string]string) {
				mutateG0Raw(t, examples, commandPair, cleanPair)
			},
		},
		{
			name: "pair directions disagree",
			mutate: func(examples map[string]catalogExample, _ map[string]string) {
				g0 := examples[fileCatalogExampleID]
				temporary := []byte(`"pair": "sot/examples/__pair-swap__.json"`)
				mutated := bytes.Replace(g0.raw, cleanPair, temporary, 1)
				mutated = bytes.Replace(mutated, commandPair, cleanPair, 1)
				mutated = bytes.Replace(mutated, temporary, commandPair, 1)
				if bytes.Equal(mutated, g0.raw) {
					t.Fatal("pair-direction mutation did not change the G0 catalog")
				}
				g0.raw = mutated
				examples[fileCatalogExampleID] = g0
			},
		},
		{
			name: "missing schema",
			mutate: func(_ map[string]catalogExample, schemas map[string]string) {
				delete(schemas, authoritativePairs[0].schemaID)
			},
		},
		{
			name: "extra schema",
			mutate: func(_ map[string]catalogExample, schemas map[string]string) {
				schemas["https://mulgae.local/schemas/extra.schema.json"] = "schemas/extra.schema.json"
			},
		},
		{
			name: "missing example",
			mutate: func(examples map[string]catalogExample, _ map[string]string) {
				delete(examples, authoritativePairs[0].exampleID)
			},
		},
		{
			name: "extra example",
			mutate: func(examples map[string]catalogExample, _ map[string]string) {
				examples["example:extra.valid.json"] = examples[authoritativePairs[0].exampleID]
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			examples := cloneCatalogExamples(baseExamples)
			schemas := cloneSchemaSources(baseSchemas)
			test.mutate(examples, schemas)
			if _, err := buildPairs(examples, schemas); err == nil {
				t.Fatal("buildPairs accepted a reverse-pair or cardinality violation")
			}
		})
	}
}

func builtinPairInputs(t *testing.T) (map[string]catalogExample, map[string]string) {
	t.Helper()
	ctx := context.Background()
	catalog := builtin.NewCatalog()
	metadata, err := catalog.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	examples := make(map[string]catalogExample)
	schemas := make(map[string]string)
	for _, asset := range metadata {
		switch asset.Kind() {
		case ports.AssetKindSchema:
			schemas[asset.ID().String()] = asset.Source().String()
		case ports.AssetKindExample:
			if asset.MediaType() != "application/json" {
				continue
			}
			_, raw, readErr := catalog.Read(ctx, asset.ID())
			if readErr != nil {
				t.Fatal(readErr)
			}
			examples[asset.ID().String()] = catalogExample{metadata: asset, raw: raw}
		}
	}
	return examples, schemas
}

func mutateG0Raw(t *testing.T, examples map[string]catalogExample, old, replacement []byte) {
	t.Helper()
	g0 := examples[fileCatalogExampleID]
	mutated := bytes.Replace(g0.raw, old, replacement, 1)
	if bytes.Equal(mutated, g0.raw) {
		t.Fatal("test mutation did not change the G0 catalog")
	}
	g0.raw = mutated
	examples[fileCatalogExampleID] = g0
}

func cloneCatalogExamples(examples map[string]catalogExample) map[string]catalogExample {
	cloned := make(map[string]catalogExample, len(examples))
	for id, example := range examples {
		example.raw = append([]byte(nil), example.raw...)
		cloned[id] = example
	}
	return cloned
}

func cloneSchemaSources(schemas map[string]string) map[string]string {
	cloned := make(map[string]string, len(schemas))
	for id, source := range schemas {
		cloned[id] = source
	}
	return cloned
}

var (
	sharedBuiltinValidatorOnce sync.Once
	sharedBuiltinValidator     *Validator
	sharedBuiltinValidatorErr  error
)

func sharedBuiltinTestValidator() (*Validator, error) {
	sharedBuiltinValidatorOnce.Do(func() {
		sharedBuiltinValidator, sharedBuiltinValidatorErr = New(context.Background(), builtin.NewCatalog())
	})
	return sharedBuiltinValidator, sharedBuiltinValidatorErr
}

func newBuiltinValidator(t *testing.T) *Validator {
	t.Helper()
	validator, err := sharedBuiltinTestValidator()
	if err != nil {
		t.Fatalf("New(builtin catalog): %v", err)
	}
	return validator
}

func mustAssetID(t *testing.T, value string) ports.AssetID {
	t.Helper()
	id, err := ports.ParseAssetID(value)
	if err != nil {
		t.Fatalf("ParseAssetID(%q): %v", value, err)
	}
	return id
}

func TestLiveNormalizedSchemaRejectsRetiredCapturedSource(t *testing.T) {
	ctx := context.Background()
	validator := newBuiltinValidator(t)
	schemaID := mustAssetID(t, "https://mulgae.local/schemas/mulgae-provider-review-output.v2.schema.json")
	_, raw, err := builtin.NewCatalog().Read(ctx, mustAssetID(t, "example:provider-review-output.v2.valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(ctx, schemaID, raw); err != nil {
		t.Fatalf("valid live normalized example: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	item := document["findings"].([]any)[0].(map[string]any)["evidence"].([]any)[0].(map[string]any)
	item["source"] = map[string]any{
		"session_id":            "s_018f0d1a-0000-7000-8000-000000000001",
		"run_id":                "r_018f0d1a-0000-7000-8000-000000000002",
		"review_id":             "018f0d1a-0000-7000-8000-000000000003",
		"finding_id":            "F001",
		"source_target_sha256":  "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
		"source_excerpt_sha256": "sha256:" + string(bytes.Repeat([]byte("b"), 64)),
	}
	bad, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(ctx, schemaID, bad); err == nil {
		t.Error("live normalized schema accepted retired captured source identity")
	}
}
