// Package artifactwire owns primitive persisted representations shared by
// writers and readers. Its values carry no validation or storage authority.
package artifactwire

const (
	SupportIndexV5       = "mulgae-run-support-index.v5"
	SupportIndexV5Schema = "https://mulgae.local/schemas/mulgae-run-support-index.v5.schema.json"
)

type ArtifactIdentity struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type SupportIndex struct {
	SchemaVersion string             `json:"schema_version"`
	Artifacts     []ArtifactIdentity `json:"artifacts"`
}
