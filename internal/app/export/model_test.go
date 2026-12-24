package export

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestExportStagedFindingPreservesIndexEvidence(t *testing.T) {
	for _, side := range []string{"index", "invalid"} {
		t.Run(side, func(t *testing.T) {
			source := validProjection()
			source.CurrentIdentity.Side = side
			source.Evidence[0].Side = side
			bundle, manifest, err := BuildRedactedBundle(source, validOptions())
			if side == "invalid" {
				if !errors.Is(err, ErrMalformedProjection) {
					t.Fatalf("invalid side error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var evidence []Evidence
			decodeBundleMember(t, bundle, "evidence.json", &evidence)
			if manifest.CurrentIdentity.Side != side || len(evidence) != 1 || evidence[0].Side != side {
				t.Fatal("export changed staged evidence identity")
			}
		})
	}
}

func TestEvidenceAndCurrentIdentityMarshalDistinctExcerptDigests(t *testing.T) {
	sourceDigest := testHash("e")
	currentDigest := testHash("0")

	body, err := json.Marshal(struct {
		Evidence        Evidence        `json:"evidence"`
		CurrentIdentity CurrentIdentity `json:"current_identity"`
	}{
		Evidence: Evidence{
			SourceExcerptSHA256:  sourceDigest,
			CurrentExcerptSHA256: currentDigest,
		},
		CurrentIdentity: CurrentIdentity{CurrentExcerptSHA256: currentDigest},
	})
	if err != nil {
		t.Fatal(err)
	}

	var decoded struct {
		Evidence struct {
			SourceExcerptSHA256  string `json:"source_excerpt_sha256"`
			CurrentExcerptSHA256 string `json:"current_excerpt_sha256"`
		} `json:"evidence"`
		CurrentIdentity struct {
			CurrentExcerptSHA256 string `json:"current_excerpt_sha256"`
		} `json:"current_identity"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Evidence.SourceExcerptSHA256 != sourceDigest || decoded.Evidence.CurrentExcerptSHA256 != currentDigest || decoded.CurrentIdentity.CurrentExcerptSHA256 != currentDigest {
		t.Fatalf("excerpt digest mapping = %#v", decoded)
	}
}
