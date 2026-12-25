package query

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/domain"
)

func TestLiveReceiptPreservesLegacyMeaningAndBindsSourceSelection(t *testing.T) {
	legacy := receiptContractFixture()
	oldIdentity, err := legacy.Identity()
	if err != nil {
		t.Fatal(err)
	}
	live := legacy
	live.SchemaVersion, live.TargetSHA256, live.SourceIdentitySHA256 = LiveInspectionReceiptVersion, "", legacy.TargetSHA256
	live.CaptureIdentity, live.CaptureAvailability = "", "not_captured"
	identity, err := live.Identity()
	if err != nil || identity == oldIdentity {
		t.Fatal("live receipt reused captured identity semantics")
	}
	data, _ := json.Marshal(live)
	if _, err := DecodeInspectionReceipt(data); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*InspectionReceipt){
		"captured hash": func(r *InspectionReceipt) { r.TargetSHA256 = legacy.TargetSHA256 },
		"capture claim": func(r *InspectionReceipt) {
			r.CaptureAvailability = "verified"
			r.CaptureIdentity = legacy.TargetSHA256
		},
		"absent source":   func(r *InspectionReceipt) { r.SourceIdentitySHA256 = "" },
		"unknown version": func(r *InspectionReceipt) { r.SchemaVersion = "mulgae-publication-receipt.v99" },
		"child lineage":   func(r *InspectionReceipt) { r.RunType = "rerun" },
		"composite run":   func(r *InspectionReceipt) { r.RunType = string(domain.RunTypeComposite) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := live
			mutate(&bad)
			if _, err := bad.Identity(); err == nil {
				t.Fatal("accepted mixed or unsupported source receipt")
			}
		})
	}
	legacy.SourceIdentitySHA256 = live.SourceIdentitySHA256
	if _, err := legacy.Identity(); err == nil {
		t.Fatal("historical receipt reinterpreted selection metadata as content")
	}
	live.SourceIdentitySHA256 = "sha256:" + strings.Repeat("2", 64)
	changed, _ := live.Identity()
	if changed == identity {
		t.Fatal("receipt omitted selection identity")
	}
}

func TestLiveCompositeReceiptAndRequirementsPage(t *testing.T) {
	raw, err := os.ReadFile("../../builtin/assets/examples/publication-receipt.v3.valid.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := DecodeInspectionReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	page, err := (CommittedReview{}).requirementsPage(receipt, 0, "")
	if err != nil || page.SchemaVersion != LiveCompositeRequirementsReadVersion || page.Receipt != receipt {
		t.Fatalf("composite requirements page: %#v, %v", page, err)
	}
	receipt.RunType = string(domain.RunTypeReview)
	if _, err := receipt.Identity(); err == nil {
		t.Fatal("composite receipt admitted ordinary review")
	}
}

func TestLiveReceiptExampleHasCanonicalSelectionIdentity(t *testing.T) {
	data, err := os.ReadFile("../../builtin/assets/examples/publication-receipt.v2.valid.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := DecodeInspectionReceipt(data)
	if err != nil || receipt.SchemaVersion != LiveInspectionReceiptVersion || receipt.TargetSHA256 != "" || receipt.CaptureAvailability != "not_captured" {
		t.Fatalf("live receipt example: %+v, %v", receipt, err)
	}
}

func TestLiveQueryRejectsReboundOperandsAndProvenance(t *testing.T) {
	_, noChangeSnapshot, _, _ := queryNoChangeCommittedFixture(t)
	data := noChangeSnapshot.Final().Bytes()
	provider := queryProductionFinalDTO().Provenance.Production.Providers[0]
	if !validProductionProvider(provider) {
		t.Fatal("provider fixture is not independently valid")
	}
	for name, mutate := range map[string]func(*finalDTO){
		"base operand":   func(f *finalDTO) { oid := strings.Repeat("a", 40); f.Target.BaseOID = &oid },
		"head operand":   func(f *finalDTO) { oid := strings.Repeat("a", 40); f.Target.HeadOID = &oid },
		"build mismatch": func(f *finalDTO) { f.Provenance.LiveProduction.BuildVersion = "other" },
		"source mismatch": func(f *finalDTO) {
			f.Provenance.LiveProduction.SourceIdentitySHA256 = "sha256:" + strings.Repeat("a", 64)
		},
		"providers on empty selection": func(f *finalDTO) { f.Provenance.LiveProduction.Providers = []productionProviderDTO{provider} },
		"objective without digest":     func(f *finalDTO) { f.Provenance.LiveProduction.ObjectivePresent = true },
		"digest without objective": func(f *finalDTO) {
			digest := "sha256:" + strings.Repeat("a", 64)
			f.Provenance.LiveProduction.ObjectiveSHA256 = &digest
		},
	} {
		t.Run(name, func(t *testing.T) {
			final, err := decodeFinalDTO(data)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := validateLiveQueryTarget(final); err != nil {
				t.Fatalf("valid live example: %v", err)
			}
			mutate(&final)
			if _, err := validateLiveQueryTarget(final); err == nil {
				t.Fatal("live reader accepted rebound operands or provenance")
			}
		})
	}
}
