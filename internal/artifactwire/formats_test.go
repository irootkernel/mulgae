package artifactwire

import "testing"

func TestContextRefManifestPredicates(t *testing.T) {
	manifests := []string{
		"mulgae-run-manifest.v1", "mulgae-run-manifest.v5", "mulgae-run-manifest.v6", RunManifestV7,
		"mulgae-composite-run-manifest.v2", "mulgae-composite-run-manifest.v3", CompositeRunManifestV4,
	}
	reviews := []string{
		"mulgae-review-artifact.v1", "mulgae-review-artifact.v5", ReviewArtifactV6,
		"mulgae-composite-review-artifact.v2", CompositeReviewArtifactV3,
	}
	for _, manifest := range manifests {
		isOrdinary := manifest == RunManifestV7
		isComposite := manifest == CompositeRunManifestV4
		isActive := isOrdinary || isComposite
		checks := []struct {
			name string
			got  bool
			want bool
		}{
			{"CurrentRecoveryManifest", CurrentRecoveryManifest(manifest), isOrdinary},
			{"CompositeManifestFormat", CompositeManifestFormat(manifest), isComposite},
			{"ManifestHasContextRefs", ManifestHasContextRefs(manifest), isActive},
			{"LiveManifestFormat", LiveManifestFormat(manifest), isActive},
			{"ManifestHasRequirementsBinding", ManifestHasRequirementsBinding(manifest), isActive},
			{"ManifestHasQualificationBlocks", ManifestHasQualificationBlocks(manifest), isActive},
		}
		for _, check := range checks {
			if check.got != check.want {
				t.Errorf("%s(%s) = %t, want %t", check.name, manifest, check.got, check.want)
			}
		}
		wantIndex := ""
		if isOrdinary {
			wantIndex = SupportIndexV5
		} else if isComposite {
			wantIndex = SupportIndexV6
		}
		if got := LiveSupportIndexVersion(manifest); got != wantIndex {
			t.Errorf("LiveSupportIndexVersion(%s) = %q, want %q", manifest, got, wantIndex)
		}
		for _, review := range reviews {
			ordinary := review == ReviewArtifactV6 && manifest == RunManifestV7
			composite := review == CompositeReviewArtifactV3 && manifest == CompositeRunManifestV4
			if LiveOrdinaryPair(review, manifest) != ordinary {
				t.Errorf("LiveOrdinaryPair(%s, %s) = %t, want %t", review, manifest, !ordinary, ordinary)
			}
			if LiveCompositePair(review, manifest) != composite {
				t.Errorf("LiveCompositePair(%s, %s) = %t, want %t", review, manifest, !composite, composite)
			}
			if QualificationPairCompatible(review, manifest) != (ordinary || composite) {
				t.Errorf("QualificationPairCompatible(%s, %s) = %t, want %t", review, manifest, !(ordinary || composite), ordinary || composite)
			}
		}
	}
}
