package validation

import (
	"context"
	"encoding/json"

	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
)

func TestApplyRepairCandidateReturnsTypedRepairPlanCause(t *testing.T) {
	validator := testReviewValidator(t, &recordingSchemaValidator{})
	_, _, err := validator.ApplyRepairCandidate(
		context.Background(), validProviderReview(), []byte(`{"schema_version":"mulgae-repair-patch.v1","repairs":[]}`), testScope(), RepairPlan{},
	)
	if err == nil {
		t.Fatal("invalid repair plan was accepted")
	}
	if cause, ok := RuntimeCause(err); !ok || cause != domain.DiagnosticCauseCandidateRepairPlanInvalid {
		t.Fatalf("repair plan cause = %q, present = %t", cause, ok)
	}
}

func marshalRepairPatch(t *testing.T, repairs []map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schema_version": "mulgae-repair-patch.v1",
		"repairs":        repairs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestApplyRepairFillsOnlyAnAllowedMissingProviderValue(t *testing.T) {
	schema := &recordingSchemaValidator{}
	validator := testReviewValidator(t, schema)
	original := providerReviewWith(t, func(document map[string]any) {
		finding := document["findings"].([]any)[0].(map[string]any)
		finding["recommendation"] = nil
	})
	_, plan, err := validator.Validate(context.Background(), original, testScope())
	if err == nil || plan == nil || plan.Mode() != RepairModeFillMissingFields || len(plan.AllowedPaths()) != 1 || plan.AllowedPaths()[0] != "/findings/0/recommendation" {
		t.Fatalf("classification: err=%v plan=%#v", err, plan)
	}
	patched := marshalRepairPatch(t, []map[string]any{{
		"path":  "/findings/0/recommendation",
		"value": "Treat a valid finding as a successful role result.",
	}})
	review, err := validator.ApplyRepair(context.Background(), original, patched, testScope(), *plan)
	if err != nil {
		t.Fatal(err)
	}
	if !review.Repaired() || string(review.OriginalRaw()) != string(original) || string(review.RepairedRaw()) != string(patched) || len(review.Findings()) != 1 {
		t.Fatalf("repaired review = %#v", review)
	}
	repaired := review.RepairedRaw()
	repaired[0] = '!'
	if string(review.RepairedRaw()) != string(patched) {
		t.Fatal("RepairedRaw leaked mutable storage")
	}
	if len(schema.calls) != 3 || schema.calls[0].id.String() != ProviderReviewWireSchemaID || schema.calls[1].id.String() != repairPatchSchemaID || schema.calls[2].id.String() != ProviderReviewWireSchemaID {
		t.Fatalf("schema calls = %#v", schema.calls)
	}
}

func TestApplyRepairReformatRevalidatesReplacementWithoutPatch(t *testing.T) {
	validator := testReviewValidator(t, &recordingSchemaValidator{})
	original := []byte("```json\nnot-json\n```")
	_, plan, err := validator.Validate(context.Background(), original, testScope())
	if err == nil || plan == nil || plan.Mode() != RepairModeReformatOnly {
		t.Fatalf("classification: err=%v plan=%#v", err, plan)
	}
	review, err := validator.ApplyRepair(context.Background(), original, validProviderReview(), testScope(), *plan)
	if err != nil {
		t.Fatal(err)
	}
	if !review.Repaired() || len(review.Findings()) != 1 {
		t.Fatalf("reformatted review = %#v", review)
	}
}
