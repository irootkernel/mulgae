package providercli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/irootkernel/mulgae/internal/ports"
)

type WorkspaceSnapshotFile struct {
	path              ports.SafeRelativePath
	bytes             []byte
	sha256, mediaType string
}

func NewWorkspaceSnapshotFile(path ports.SafeRelativePath, bytes []byte, expectedSHA256 string) (WorkspaceSnapshotFile, error) {
	if !path.Valid() || workspaceReservedPath(path.String()) || !utf8.Valid(bytes) || strings.IndexByte(string(bytes), 0) >= 0 {
		return WorkspaceSnapshotFile{}, fmt.Errorf("workspace snapshot file: path and bytes must be canonical UTF-8 without NUL")
	}
	if !workspaceSHA256(expectedSHA256) {
		return WorkspaceSnapshotFile{}, fmt.Errorf("workspace snapshot file: invalid SHA-256 identity")
	}
	actual := sha256.Sum256(bytes)
	if expectedSHA256 != "sha256:"+hex.EncodeToString(actual[:]) {
		return WorkspaceSnapshotFile{}, fmt.Errorf("workspace snapshot file: expected SHA-256 does not match bytes")
	}
	return WorkspaceSnapshotFile{path: path, bytes: append([]byte(nil), bytes...), sha256: expectedSHA256, mediaType: "text/plain"}, nil
}

func (file WorkspaceSnapshotFile) Path() ports.SafeRelativePath { return file.path }
func (file WorkspaceSnapshotFile) Bytes() []byte                { return append([]byte(nil), file.bytes...) }
func (file WorkspaceSnapshotFile) SHA256() string               { return file.sha256 }
func (file WorkspaceSnapshotFile) MediaType() string {
	if file.mediaType == "" {
		return "text/plain"
	}
	return file.mediaType
}
func (file WorkspaceSnapshotFile) IsText() bool { return file.MediaType() == "text/plain" }

type WorkspaceSnapshotRequest struct {
	files          []WorkspaceSnapshotFile
	policyIdentity string
}

func NewWorkspaceSnapshotRequest(files []WorkspaceSnapshotFile, policyIdentity string) (WorkspaceSnapshotRequest, error) {
	if policyIdentity == "" || !utf8.ValidString(policyIdentity) || strings.IndexByte(policyIdentity, 0) >= 0 {
		return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: invalid policy identity")
	}
	copied := append([]WorkspaceSnapshotFile(nil), files...)
	previous := ""
	foldedPaths := make(map[string]struct{}, len(copied))
	for i, file := range copied {
		if file.path.String() == "" || !file.path.Valid() || workspaceReservedPath(file.path.String()) || !validWorkspaceFileBytes(file) || !workspaceSHA256(file.sha256) {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: invalid file %d", i)
		}
		actual := sha256.Sum256(file.bytes)
		if file.sha256 != "sha256:"+hex.EncodeToString(actual[:]) {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: file %q identity mismatch", file.path.String())
		}
		current := file.path.String()
		if i > 0 && (previous >= current || strings.HasPrefix(current, previous+"/")) {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: paths must be strictly lexicographic, unique, and non-colliding")
		}
		folded := strings.ToLower(current)
		if _, exists := foldedPaths[folded]; exists {
			return WorkspaceSnapshotRequest{}, fmt.Errorf("workspace snapshot request: case-fold path collision")
		}
		foldedPaths[folded] = struct{}{}
		previous = current
		copied[i].bytes = append([]byte(nil), file.bytes...)
	}
	return WorkspaceSnapshotRequest{files: copied, policyIdentity: policyIdentity}, nil
}

func (request WorkspaceSnapshotRequest) Files() []WorkspaceSnapshotFile {
	files := append([]WorkspaceSnapshotFile(nil), request.files...)
	for i := range files {
		files[i].bytes = append([]byte(nil), files[i].bytes...)
	}
	return files
}
func (request WorkspaceSnapshotRequest) PolicyIdentity() string { return request.policyIdentity }
func (request WorkspaceSnapshotRequest) Valid() bool {
	_, err := NewWorkspaceSnapshotRequest(request.files, request.policyIdentity)
	return err == nil
}

type QualificationWorkspaceLeaseFactory interface {
	MaterializeQualificationLease(context.Context, WorkspaceSnapshotRequest) (ports.QualificationWorkspaceLease, error)
}

func SortWorkspaceSnapshotFiles(files []WorkspaceSnapshotFile) {
	sort.Slice(files, func(i, j int) bool {
		return files[i].Path().String() < files[j].Path().String()
	})
}

func validWorkspaceFileBytes(file WorkspaceSnapshotFile) bool {
	return file.IsText() && utf8.Valid(file.bytes) && strings.IndexByte(string(file.bytes), 0) < 0
}

func workspaceReservedPath(value string) bool {
	for _, part := range strings.Split(value, "/") {
		if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".mulgae") || strings.EqualFold(part, ".gitignore") || strings.EqualFold(part, ".mulgaeignore") {
			return true
		}
	}
	return false
}

func workspaceSHA256(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && value == strings.ToLower(value)
}
