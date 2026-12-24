package jsonschema

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
)

func TestCurrentProviderEvidenceBaseAdmitsOnlyActiveFamilies(t *testing.T) {
	t.Parallel()

	document := readAssetJSON(t, "schemas/mulgae-provider-contract-evidence.v4.schema.json").(map[string]any)
	definitions := document["$defs"].(map[string]any)
	providerBase := definitions["provider_base"].(map[string]any)
	properties := providerBase["properties"].(map[string]any)
	family := properties["family"].(map[string]any)
	got := family["enum"].([]any)
	want := []any{"zcode", "grok"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("provider base families = %v, want %v", got, want)
	}
}

func TestCurrentInitZCodeModelPatternRejectsTrailingSlash(t *testing.T) {
	t.Parallel()

	document := readAssetJSON(t, "schemas/mulgae-command-result.v27.schema.json").(map[string]any)
	definitions := document["$defs"].(map[string]any)
	requests := definitions["requests"].(map[string]any)
	accepted := requests["init_accepted"].(map[string]any)
	properties := accepted["properties"].(map[string]any)
	overrides := properties["overrides"].(map[string]any)["properties"].(map[string]any)
	pattern := overrides["zcode_model"].(map[string]any)["pattern"].(string)
	regexp, err := compileECMARegexp(pattern)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"account:zai-individual-coding-plan/GLM-5.3", true},
		{"account:zai-individual-coding-plan/GLM-5.3/variant", true},
		{"account:zai-individual-coding-plan/GLM-5.3/", false},
	} {
		if got := regexp.MatchString(test.value); got != test.want {
			t.Fatalf("zcode_model pattern matches %q = %t, want %t", test.value, got, test.want)
		}
	}
}

func TestActiveContractsRejectRetiredProvidersAndFields(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	validator := newBuiltinValidator(t)

	retiredFamilies := []string{"agy", "codex", "cursor", "kimi"}

	for _, retired := range retiredFamilies {
		hb := readAssetJSON(t, "examples/provider-heartbeat-result.v6.valid.json").(map[string]any)
		hb["provider_id"] = retired
		raw, err := json.Marshal(hb)
		if err != nil {
			t.Fatal(err)
		}
		if err := validator.Validate(ctx, mustAssetID(t, "https://mulgae.local/schemas/mulgae-provider-heartbeat-result.v6.schema.json"), raw); err == nil {
			t.Fatalf("heartbeat v6 accepted retired provider %s", retired)
		}

		pf := readAssetJSON(t, "examples/review-preflight.v14.valid.json").(map[string]any)
		pf["transmissions"].([]any)[0].(map[string]any)["provider_family"] = retired
		raw, err = json.Marshal(pf)
		if err != nil {
			t.Fatal(err)
		}
		if err := validator.Validate(ctx, mustAssetID(t, "https://mulgae.local/schemas/mulgae-review-preflight.v14.schema.json"), raw); err == nil {
			t.Fatalf("review-preflight v14 accepted retired provider_family %s", retired)
		}

		doc := readAssetJSON(t, "examples/doctor-result.v9.valid.json").(map[string]any)
		doc["configured_provider_ids"] = []any{retired}
		raw, err = json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := validator.Validate(ctx, mustAssetID(t, "https://mulgae.local/schemas/mulgae-doctor-result.v9.schema.json"), raw); err == nil {
			t.Fatalf("doctor v9 accepted retired configured_provider_ids %s", retired)
		}
	}

	hbWithProfile := readAssetJSON(t, "examples/provider-heartbeat-result.v6.valid.json").(map[string]any)
	hbWithProfile["credential_profile"] = ""
	raw, err := json.Marshal(hbWithProfile)
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(ctx, mustAssetID(t, "https://mulgae.local/schemas/mulgae-provider-heartbeat-result.v6.schema.json"), raw); err == nil {
		t.Fatal("heartbeat v6 accepted retired credential_profile field")
	}

	pf := readAssetJSON(t, "examples/review-preflight.v14.valid.json").(map[string]any)
	pf["transmissions"].([]any)[0].(map[string]any)["permission_mode"] = "safe"
	raw, err = json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(ctx, mustAssetID(t, "https://mulgae.local/schemas/mulgae-review-preflight.v14.schema.json"), raw); err == nil {
		t.Fatal("review-preflight v14 accepted retired permission_mode safe")
	}

	cmd := readAssetJSON(t, "schemas/mulgae-command-result.v27.schema.json").(map[string]any)
	defs := cmd["$defs"].(map[string]any)
	for _, retiredDef := range []string{"init_discovery_codex", "init_discovery_agy", "init_discovery_cursor", "init_discovery_kimi"} {
		if _, exists := defs[retiredDef]; exists {
			t.Fatalf("command-result v27 still defines %s", retiredDef)
		}
	}
	requests := defs["requests"].(map[string]any)
	overrides := requests["init_accepted"].(map[string]any)["properties"].(map[string]any)["overrides"].(map[string]any)["properties"].(map[string]any)
	for _, retiredOverride := range []string{
		"codex_executable", "codex_model", "codex_reasoning_effort",
		"agy_executable", "agy_model", "agy_reasoning_effort", "agy_permission_mode",
		"cursor_executable", "kimi_executable",
	} {
		if _, exists := overrides[retiredOverride]; exists {
			t.Fatalf("command-result v27 still defines %s override", retiredOverride)
		}
	}
	hbReqProps := requests["heartbeat"].(map[string]any)["properties"].(map[string]any)
	if _, exists := hbReqProps["credential_profile"]; exists {
		t.Fatal("command-result v27 heartbeat request still defines credential_profile")
	}
}
