package artifactwire

// Active persisted artifact schema constants.
const (
	ReviewArtifactV6                = "mulgae-review-artifact.v6"
	ReviewArtifactV6Schema          = "https://mulgae.local/schemas/mulgae-review-artifact.v6.schema.json"
	RunManifestV7                   = "mulgae-run-manifest.v7"
	RunManifestV7Schema             = "https://mulgae.local/schemas/mulgae-run-manifest.v7.schema.json"
	CompositeReviewArtifactV3       = "mulgae-composite-review-artifact.v3"
	CompositeReviewArtifactV3Schema = "https://mulgae.local/schemas/mulgae-composite-review-artifact.v3.schema.json"
	CompositeRunManifestV4          = "mulgae-composite-run-manifest.v4"
	CompositeRunManifestV4Schema    = "https://mulgae.local/schemas/mulgae-composite-run-manifest.v4.schema.json"
	PublicationJournalV1            = "mulgae-publication-journal.v1"
	PublicationStatusV1             = "mulgae-publication-status.v1"
	PublicationEpochV1              = "mulgae-publication-epoch.v1"
	LineageEdgeV1                   = "mulgae-lineage-edge.v1"
	CorruptionDiagnosticV1          = "mulgae-publication-corruption.v1"
	CapturedReviewArchiveV1         = "mulgae-captured-review-archive.v1"
	CapturedReviewArchiveV2         = "mulgae-captured-review-archive.v2"
)

// LiveOrdinaryPair selects the active matching live ordinary format pair.
func LiveOrdinaryPair(review, manifest string) bool {
	return review == ReviewArtifactV6 && manifest == RunManifestV7
}

func LiveReviewFormat(version string) bool {
	return version == ReviewArtifactV6
}

func LiveCompositePair(review, manifest string) bool {
	return review == CompositeReviewArtifactV3 && manifest == CompositeRunManifestV4
}

// CurrentRecoveryManifest reports an active ordinary manifest.
func CurrentRecoveryManifest(version string) bool {
	return version == RunManifestV7
}

// CompositeManifestFormat reports an active live composite manifest.
func CompositeManifestFormat(version string) bool {
	return version == CompositeRunManifestV4
}

// ManifestHasContextRefs reports a manifest version that records the caller
// context refs at admission.
func ManifestHasContextRefs(version string) bool {
	return version == RunManifestV7 || version == CompositeRunManifestV4
}

func LiveManifestFormat(version string) bool {
	return version == RunManifestV7 || version == CompositeRunManifestV4
}

func ReviewHasRequirementsBinding(version string) bool {
	return version == ReviewArtifactV6 || version == CompositeReviewArtifactV3
}

func ManifestHasRequirementsBinding(version string) bool {
	return version == RunManifestV7 || version == CompositeRunManifestV4
}

func QualificationPairCompatible(review, manifest string) bool {
	return LiveOrdinaryPair(review, manifest) || LiveCompositePair(review, manifest)
}

func ReviewHasQualificationBlocks(version string) bool {
	return version == ReviewArtifactV6 || version == CompositeReviewArtifactV3
}

func ManifestHasQualificationBlocks(version string) bool {
	return version == RunManifestV7 || version == CompositeRunManifestV4
}

func LiveSupportIndexVersion(manifest string) string {
	switch manifest {
	case CompositeRunManifestV4:
		return SupportIndexV6
	case RunManifestV7:
		return SupportIndexV5
	default:
		return ""
	}
}
