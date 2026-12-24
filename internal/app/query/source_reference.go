package query

func (lineage CommittedLineage) SourceRecoveryManifestSHA256() (string, bool) {
	if lineage.sourceRecoveryManifestSHA256 == nil {
		return "", false
	}
	return *lineage.sourceRecoveryManifestSHA256, true
}
