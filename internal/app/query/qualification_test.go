package query

import (
	"slices"
	"testing"

	coreapp "github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestV5QualificationBlockVerifiedReads(t *testing.T) {
	catalog := builtin.NewCatalog()
	example := func(name string) []byte {
		t.Helper()
		ver := ".v6.valid.json"
		if name == "run-manifest" {
			ver = ".v7.valid.json"
		}
		id, err := ports.ParseAssetID("example:" + name + ver)
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := catalog.Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	final, err := decodeFinalDTO(example("review-artifact"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := decodeManifestDTO(example("run-manifest"))
	if err != nil {
		t.Fatal(err)
	}
	roles, _, err := buildRoles(final.RoleOutcomes)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := publicationRoleFailures(manifest, roles)
	want := []domain.RoleFailure{{Role: domain.RoleSecurity, ProviderInstance: "zcode-security", ProviderFamily: "zcode",
		Stage: domain.FailureStageQualification, Class: domain.FailureAuthentication, ReasonCode: "login_required", AttemptCount: 0}}
	if err != nil || !slices.Equal(rows, want) {
		t.Fatalf("v5 verified role failure rows=%#v %v", rows, err)
	}
	for name, mutate := range map[string]func(*finalDTO, *manifestDTO){
		"missing rows": func(_ *finalDTO, manifest *manifestDTO) { manifest.QualificationBlocks = nil },
		"duplicate roles": func(_ *finalDTO, manifest *manifestDTO) {
			rows := append(slices.Clone(*manifest.QualificationBlocks), (*manifest.QualificationBlocks)[0])
			manifest.QualificationBlocks = &rows
		},
		"blocked attempt": func(_ *finalDTO, manifest *manifestDTO) {
			copy := manifest.Attempts[0]
			copy.Role, copy.ProviderInstance = "security", "zcode-security"
			manifest.Attempts = append(slices.Clone(manifest.Attempts), copy)
		},
		"missing accepted peer": func(final *finalDTO, _ *manifestDTO) { final.RoleOutcomes = final.RoleOutcomes[1:] },
		"blocked findings": func(final *finalDTO, _ *manifestDTO) {
			final.RoleOutcomes = slices.Clone(final.RoleOutcomes)
			final.RoleOutcomes[1].ValidFindingIDs = []string{"F001"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, m := final, manifest
			mutate(&f, &m)
			if err := coreapp.ValidateQualificationBindings(f.SchemaVersion, f.RoleOutcomes, m.QualificationBlocks, m.Attempts, f.Provenance.LiveProduction, len(f.Target.LiveSource.BinaryEvidence)); err == nil {
				t.Fatal("invalid verified qualification inventory accepted")
			}
		})
	}
}
