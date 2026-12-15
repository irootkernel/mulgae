package domain

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestBuildLockAttributionFromCandidates(t *testing.T) {
	projectRef := "aq:git:repo:" + strings.Repeat("a", 64)
	runRef := "aq:mulgae:run:r_019f596a-cfe4-7c9c-b82e-7149158243ba"
	parentRef := "aq:mulgae:run:r_019f596a-cf80-7c67-b265-f37053d51ccf"

	numbered := func(prefix string, count int) []string {
		out := make([]string, count)
		for i := range out {
			out[i] = fmt.Sprintf("aq:test:%s:%02d", prefix, i+1)
		}
		return out
	}

	t.Run("zero_caller_refs_git_root", func(t *testing.T) {
		got, dropped := BuildLockAttributionFromCandidates(projectRef, runRef, "", nil)
		if dropped != 0 || !slices.Equal(got.RawValues(), []string{projectRef, runRef}) {
			t.Fatalf("got=%v dropped=%d", got.RawValues(), dropped)
		}
	})

	t.Run("zero_caller_refs_non_git_root", func(t *testing.T) {
		got, dropped := BuildLockAttributionFromCandidates("", runRef, "", nil)
		if dropped != 0 || !slices.Equal(got.RawValues(), []string{runRef}) {
			t.Fatalf("got=%v dropped=%d", got.RawValues(), dropped)
		}
	})

	t.Run("fourteen_explicit_fills_all_sixteen_slots", func(t *testing.T) {
		fourteen := numbered("exp", 14)
		got, dropped := BuildLockAttributionFromCandidates(projectRef, runRef, "", fourteen)
		want := append([]string{projectRef, runRef}, fourteen...)
		if dropped != 0 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("len=%d dropped=%d got=%v", got.Len(), dropped, got.RawValues())
		}
	})

	t.Run("sixteen_ambient_truncates_trailing_two_on_git_root", func(t *testing.T) {
		sixteen := numbered("amb", 16)
		got, dropped := BuildLockAttributionFromCandidates(projectRef, runRef, "", sixteen)
		want := append([]string{projectRef, runRef}, sixteen[:14]...)
		if dropped != 2 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("dropped=%d got=%v want=%v", dropped, got.RawValues(), want)
		}
	})

	t.Run("sixteen_ambient_truncates_trailing_one_on_non_git_root", func(t *testing.T) {
		sixteen := numbered("amb", 16)
		got, dropped := BuildLockAttributionFromCandidates("", runRef, "", sixteen)
		want := append([]string{runRef}, sixteen[:15]...)
		if dropped != 1 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("dropped=%d got=%v want=%v", dropped, got.RawValues(), want)
		}
	})

	t.Run("dedup_before_cap_merges_project_and_run_repeats_without_drop", func(t *testing.T) {
		fourteen := numbered("exp", 14)
		stored := append(append([]string{}, fourteen...), projectRef, runRef, fourteen[0])
		got, dropped := BuildLockAttributionFromCandidates(projectRef, runRef, "", stored)
		want := append([]string{projectRef, runRef}, fourteen...)
		if dropped != 0 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("dropped=%d got=%v want=%v", dropped, got.RawValues(), want)
		}
	})

	t.Run("parent_run_ref_excluded_before_dedup_and_cap_without_drop", func(t *testing.T) {
		fourteen := numbered("res", 14)
		stored := append([]string{parentRef}, fourteen...)
		got, dropped := BuildLockAttributionFromCandidates(projectRef, runRef, parentRef, stored)
		want := append([]string{projectRef, runRef}, fourteen...)
		if dropped != 0 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("dropped=%d got=%v want=%v", dropped, got.RawValues(), want)
		}
		// 15 distinct + parent_run_ref -> parent excluded without drop, only 15th overflows.
		fifteen := numbered("res", 15)
		stored16 := append([]string{parentRef}, fifteen...)
		got2, dropped2 := BuildLockAttributionFromCandidates(projectRef, runRef, parentRef, stored16)
		want2 := append([]string{projectRef, runRef}, fifteen[:14]...)
		if dropped2 != 1 || !slices.Equal(got2.RawValues(), want2) {
			t.Fatalf("dropped=%d got=%v want=%v", dropped2, got2.RawValues(), want2)
		}
	})

	t.Run("invalid_and_over_256_bytes_dropped_whole", func(t *testing.T) {
		// Maximum valid §7.1 ref is 3 + 32 + 1 + 32 + 1 + 187 = 256 bytes.
		max256 := "aq:" + strings.Repeat("a", 32) + ":" + strings.Repeat("b", 32) + ":" + strings.Repeat("c", 187)
		if len(max256) != 256 {
			t.Fatalf("max256 len = %d", len(max256))
		}
		over256 := max256 + "d"
		stored := []string{
			"not-a-ref",
			"aq:UPPER:bad:1",
			over256,
			max256,
			"aq:ok:ref:1",
		}
		got, dropped := BuildLockAttributionFromCandidates(projectRef, runRef, "", stored)
		want := []string{projectRef, runRef, max256, "aq:ok:ref:1"}
		if dropped != 3 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("dropped=%d got=%v want=%v", dropped, got.RawValues(), want)
		}
	})

	t.Run("empty_wire_list_when_no_valid_candidates", func(t *testing.T) {
		got, dropped := BuildLockAttributionFromCandidates("", "", "", []string{"bad"})
		if got.Len() != 0 || dropped != 1 {
			t.Fatalf("len=%d dropped=%d", got.Len(), dropped)
		}
	})

	t.Run("typed_BuildLockAttribution_matches", func(t *testing.T) {
		pRef, err := ParseContextRef(projectRef)
		if err != nil {
			t.Fatal(err)
		}
		runID, err := ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243ba")
		if err != nil {
			t.Fatal(err)
		}
		parentID, err := ParseRunID("r_019f596a-cf80-7c67-b265-f37053d51ccf")
		if err != nil {
			t.Fatal(err)
		}
		stored, err := ParseContextRefs([]string{parentRef, projectRef, "aq:test:k:1"})
		if err != nil {
			t.Fatal(err)
		}
		got, dropped := BuildLockAttribution(pRef, runID, &parentID, stored)
		want := []string{projectRef, runRef, "aq:test:k:1"}
		if dropped != 0 || !slices.Equal(got.RawValues(), want) {
			t.Fatalf("typed BuildLockAttribution: dropped=%d got=%v want=%v", dropped, got.RawValues(), want)
		}
	})
}
