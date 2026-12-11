package artifactwire

import "testing"

// TestContextRefManifestPredicates is the predicate matrix over every
// manifest, review and support index version the live readers accept: the
// context-ref versions join their families and nothing else changes.
func TestContextRefManifestPredicates(t *testing.T) {
	manifests := []string{
		RunManifestV1, RunManifestV2, RunManifestV3, RunManifestV4, RunManifestV5, RunManifestV6, RunManifestV7,
		CompositeRunManifestV1, CompositeRunManifestV2, CompositeRunManifestV3, CompositeRunManifestV4,
	}
	reviews := []string{
		ReviewArtifactV1, ReviewArtifactV2, ReviewArtifactV3, ReviewArtifactV4, ReviewArtifactV5, ReviewArtifactV6,
		CompositeReviewArtifactV1, CompositeReviewArtifactV2, CompositeReviewArtifactV3,
	}
	in := func(value string, set ...string) bool {
		for _, member := range set {
			if member == value {
				return true
			}
		}
		return false
	}
	for _, manifest := range manifests {
		checks := []struct {
			name string
			got  bool
			want bool
		}{
			{"CurrentRecoveryManifest", CurrentRecoveryManifest(manifest), in(manifest, RunManifestV6, RunManifestV7)},
			{"CompositeManifestFormat", CompositeManifestFormat(manifest), in(manifest, CompositeRunManifestV3, CompositeRunManifestV4)},
			{"ManifestHasContextRefs", ManifestHasContextRefs(manifest), in(manifest, RunManifestV7, CompositeRunManifestV4)},
			{"LiveManifestFormat", LiveManifestFormat(manifest), in(manifest, RunManifestV3, RunManifestV4, RunManifestV5, RunManifestV6, RunManifestV7, CompositeRunManifestV3, CompositeRunManifestV4)},
			{"ManifestHasRequirementsBinding", ManifestHasRequirementsBinding(manifest), in(manifest, RunManifestV4, RunManifestV5, RunManifestV6, RunManifestV7, CompositeRunManifestV3, CompositeRunManifestV4)},
			{"ManifestHasQualificationBlocks", ManifestHasQualificationBlocks(manifest), in(manifest, RunManifestV5, RunManifestV6, RunManifestV7, CompositeRunManifestV3, CompositeRunManifestV4)},
		}
		for _, check := range checks {
			if check.got != check.want {
				t.Errorf("%s(%s) = %t, want %t", check.name, manifest, check.got, check.want)
			}
		}
		index := map[string]string{
			RunManifestV3: SupportIndexV3, RunManifestV4: SupportIndexV4, RunManifestV5: SupportIndexV4,
			RunManifestV6: SupportIndexV5, RunManifestV7: SupportIndexV5,
			CompositeRunManifestV3: SupportIndexV6, CompositeRunManifestV4: SupportIndexV6,
		}
		if want, live := index[manifest]; live && LiveSupportIndexVersion(manifest) != want {
			t.Errorf("LiveSupportIndexVersion(%s) = %s, want %s", manifest, LiveSupportIndexVersion(manifest), want)
		}
		for _, review := range reviews {
			ordinary := review == ReviewArtifactV3 && manifest == RunManifestV3 || review == ReviewArtifactV4 && manifest == RunManifestV4 ||
				review == ReviewArtifactV5 && manifest == RunManifestV5 || review == ReviewArtifactV6 && in(manifest, RunManifestV6, RunManifestV7)
			if LiveOrdinaryPair(review, manifest) != ordinary {
				t.Errorf("LiveOrdinaryPair(%s, %s) = %t", review, manifest, !ordinary)
			}
			composite := review == CompositeReviewArtifactV3 && in(manifest, CompositeRunManifestV3, CompositeRunManifestV4)
			if LiveCompositePair(review, manifest) != composite {
				t.Errorf("LiveCompositePair(%s, %s) = %t", review, manifest, !composite)
			}
			if (review == CompositeReviewArtifactV3 || in(manifest, CompositeRunManifestV3, CompositeRunManifestV4)) && QualificationPairCompatible(review, manifest) != composite {
				t.Errorf("QualificationPairCompatible(%s, %s) = %t, want %t", review, manifest, !composite, composite)
			}
		}
	}
}
