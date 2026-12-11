package artifactwire

// Independent format axes; callers retain version selection.
const (
	ReviewArtifactV6                = "mulgae-review-artifact.v6"
	ReviewArtifactV6Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v6.schema.json"
	RunManifestV7                   = "mulgae-run-manifest.v7"
	RunManifestV7Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v7.schema.json"
	RunManifestV6                   = "mulgae-run-manifest.v6"
	RunManifestV6Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v6.schema.json"
	ReviewArtifactV5                = "mulgae-review-artifact.v5"
	ReviewArtifactV5Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v5.schema.json"
	RunManifestV5                   = "mulgae-run-manifest.v5"
	RunManifestV5Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v5.schema.json"
	ReviewArtifactV4                = "mulgae-review-artifact.v4"
	ReviewArtifactV4Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v4.schema.json"
	RunManifestV4                   = "mulgae-run-manifest.v4"
	RunManifestV4Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v4.schema.json"
	ReviewArtifactV1                = "mulgae-review-artifact.v1"
	ReviewArtifactV1Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v1.schema.json"
	ReviewArtifactV2                = "mulgae-review-artifact.v2"
	ReviewArtifactV2Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v2.schema.json"
	ReviewArtifactV3                = "mulgae-review-artifact.v3"
	ReviewArtifactV3Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v3.schema.json"
	RunManifestV1                   = "mulgae-run-manifest.v1"
	RunManifestV1Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v1.schema.json"
	RunManifestV2                   = "mulgae-run-manifest.v2"
	RunManifestV2Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v2.schema.json"
	RunManifestV3                   = "mulgae-run-manifest.v3"
	RunManifestV3Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v3.schema.json"
	CompositeReviewArtifactV1       = "mulgae-composite-review-artifact.v1"
	CompositeReviewArtifactV1Schema = "https://mulgae.local/schemas/mulgae-composite-review-artifact.v1.schema.json"
	CompositeReviewArtifactV2       = "mulgae-composite-review-artifact.v2"
	CompositeReviewArtifactV2Schema = "https://mulgae.local/schemas/mulgae-composite-review-artifact.v2.schema.json"
	CompositeReviewArtifactV3       = "mulgae-composite-review-artifact.v3"
	CompositeReviewArtifactV3Schema = "https://mulgae.local/schemas/mulgae-composite-review-artifact.v3.schema.json"
	CompositeRunManifestV1          = "mulgae-composite-run-manifest.v1"
	CompositeRunManifestV1Schema    = "https://mulgae.local/schemas/mulgae-composite-run-manifest.v1.schema.json"
	CompositeRunManifestV2          = "mulgae-composite-run-manifest.v2"
	CompositeRunManifestV2Schema    = "https://mulgae.local/schemas/mulgae-composite-run-manifest.v2.schema.json"
	CompositeRunManifestV3          = "mulgae-composite-run-manifest.v3"
	CompositeRunManifestV3Schema    = "https://mulgae.local/schemas/mulgae-composite-run-manifest.v3.schema.json"
	CompositeRunManifestV4          = "mulgae-composite-run-manifest.v4"
	CompositeRunManifestV4Schema    = "https://mulgae.local/schemas/mulgae-composite-run-manifest.v4.schema.json"
	PublicationJournalV1            = "mulgae-publication-journal.v1"
	PublicationStatusV1             = "mulgae-publication-status.v1"
	PublicationEpochV1              = "mulgae-publication-epoch.v1"
	LineageEdgeV1                   = "mulgae-lineage-edge.v1"
	LineageEdgeV2                   = "mulgae-lineage-edge.v2"
	CorruptionDiagnosticV1          = "mulgae-publication-corruption.v1"
	CapturedReviewArchiveV1         = "mulgae-captured-review-archive.v1"
	CapturedReviewArchiveV2         = "mulgae-captured-review-archive.v2"
	RunRecoveryV1                   = "mulgae-run-recovery.v1"
	RunRecoveryV1Schema             = "https://mulgae.local/schemas/mulgae-run-recovery.v1.schema.json"
)

// LiveOrdinaryPair selects exactly the recognized matching live format pair.
func LiveOrdinaryPair(review, manifest string) bool {
	switch review {
	case ReviewArtifactV6:
		return CurrentRecoveryManifest(manifest)
	case ReviewArtifactV3:
		return manifest == RunManifestV3
	case ReviewArtifactV4:
		return manifest == RunManifestV4
	case ReviewArtifactV5:
		return manifest == RunManifestV5
	default:
		return false
	}
}

func LiveReviewFormat(version string) bool {
	switch version {
	case ReviewArtifactV3, ReviewArtifactV4, ReviewArtifactV5, ReviewArtifactV6:
		return true
	default:
		return false
	}
}

func LiveCompositePair(review, manifest string) bool {
	return review == CompositeReviewArtifactV3 && CompositeManifestFormat(manifest)
}

// CurrentRecoveryManifest reports an ordinary manifest of the selective
// recovery family: v6, or v7 with recorded context refs.
func CurrentRecoveryManifest(version string) bool {
	return version == RunManifestV6 || version == RunManifestV7
}

// CompositeManifestFormat reports a live composite manifest: v3, or v4 with
// recorded context refs.
func CompositeManifestFormat(version string) bool {
	return version == CompositeRunManifestV3 || version == CompositeRunManifestV4
}

// ManifestHasContextRefs reports a manifest version that records the caller
// context refs at admission.
func ManifestHasContextRefs(version string) bool {
	return version == RunManifestV7 || version == CompositeRunManifestV4
}

func LiveManifestFormat(version string) bool {
	switch version {
	case RunManifestV3, RunManifestV4, RunManifestV5, RunManifestV6, RunManifestV7, CompositeRunManifestV3, CompositeRunManifestV4:
		return true
	default:
		return false
	}
}

func ReviewHasRequirementsBinding(version string) bool {
	switch version {
	case ReviewArtifactV4, ReviewArtifactV5, ReviewArtifactV6, CompositeReviewArtifactV3:
		return true
	default:
		return false
	}
}

func ManifestHasRequirementsBinding(version string) bool {
	switch version {
	case RunManifestV4, RunManifestV5, RunManifestV6, RunManifestV7, CompositeRunManifestV3, CompositeRunManifestV4:
		return true
	default:
		return false
	}
}

// QualificationPairCompatible only adds the v5 pairing constraint to historical store rules.
func QualificationPairCompatible(review, manifest string) bool {
	if review == CompositeReviewArtifactV3 || CompositeManifestFormat(manifest) {
		return LiveCompositePair(review, manifest)
	}
	return !ReviewHasQualificationBlocks(review) && !ManifestHasQualificationBlocks(manifest) || LiveOrdinaryPair(review, manifest)
}

func ReviewHasQualificationBlocks(version string) bool {
	return version == ReviewArtifactV5 || version == ReviewArtifactV6 || version == CompositeReviewArtifactV3
}

func ManifestHasQualificationBlocks(version string) bool {
	return version == RunManifestV5 || CurrentRecoveryManifest(version) || CompositeManifestFormat(version)
}

func LiveSupportIndexVersion(manifest string) string {
	if CompositeManifestFormat(manifest) {
		return SupportIndexV6
	}
	if CurrentRecoveryManifest(manifest) {
		return SupportIndexV5
	}
	if ManifestHasRequirementsBinding(manifest) {
		return SupportIndexV4
	}
	return SupportIndexV3
}
