package domain

// BuildLockAttribution builds the bounded Haepari lock attribution list for an
// owned admission (EPIC-022, R4-02 / RA-2):
//
//  1. Exclude parent_run_ref from stored context_refs before validation,
//     deduplication, and capping (RA-2; never counted as an export drop).
//  2. Order candidates as [project_ref (if present), aq:mulgae:run:<run-id>,
//     stored context_refs...].
//  3. Validate each element against Rev 1.5.1 §7.1 grammar and <= 256 UTF-8
//     bytes, dropping invalid elements whole.
//  4. Deduplicate surviving elements preserving first occurrence (merged
//     duplicates never count as dropped).
//  5. Cap at 16 elements, truncating whole trailing elements past slot 16.
//
// It returns the bounded refs and the count of elements dropped due to
// grammar/length validation or the 16-element cap.
func BuildLockAttribution(projectRef ContextRef, runID RunID, parentRunID *RunID, stored ConstrainedContextRefs) (ConstrainedContextRefs, int) {
	var projectRaw, runRaw, parentRaw string
	if projectRef.Valid() {
		projectRaw = projectRef.RawValue()
	}
	if runID.String() != "" {
		runRaw = "aq:mulgae:run:" + runID.String()
	}
	if parentRunID != nil && parentRunID.String() != "" {
		parentRaw = "aq:mulgae:run:" + parentRunID.String()
	}
	return BuildLockAttributionFromCandidates(projectRaw, runRaw, parentRaw, stored.RawValues())
}

// BuildLockAttributionFromCandidates applies the R4-02 / RA-2 construction,
// validation, deduplication, and 16-element truncation rules to candidate ref
// strings. Callers holding typed domain values should use BuildLockAttribution.
func BuildLockAttributionFromCandidates(projectRef, runRef, parentRunRef string, stored []string) (ConstrainedContextRefs, int) {
	candidates := make([]string, 0, 2+len(stored))
	if projectRef != "" {
		candidates = append(candidates, projectRef)
	}
	if runRef != "" {
		candidates = append(candidates, runRef)
	}
	for _, value := range stored {
		if parentRunRef != "" && value == parentRunRef {
			continue
		}
		candidates = append(candidates, value)
	}

	var unique []ContextRef
	seen := make(map[string]struct{}, len(candidates))
	dropped := 0
	for _, raw := range candidates {
		ref, err := ParseContextRef(raw)
		if err != nil {
			dropped++
			continue
		}
		canonical := ref.RawValue()
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		unique = append(unique, ref)
	}

	if len(unique) > ContextRefRecordLimit {
		dropped += len(unique) - ContextRefRecordLimit
		unique = unique[:ContextRefRecordLimit]
	}

	return ConstrainedContextRefs{refs: unique}, dropped
}
