//go:build darwin && arm64

package recovery

import (
	"archive/zip"
	"bytes"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	adapterconfig "github.com/irootkernel/mulgae/internal/adapters/config"
	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"github.com/irootkernel/mulgae/internal/testsupport/binaryfixture"
)

func TestIntegrationSelectiveRecoveryRetainsArtistRasterObservation(t *testing.T) {
	t.Parallel()
	source := binaryfixture.RepositoryRoot(t)
	binary := binaryfixture.SharedBinary(t)
	project, env, _ := binaryfixture.NewQualificationIsolationFixture(t, source, binary, "success", "login", "", "logic")
	sharedPath, localPath := filepath.Join(project, ".mulgae/config.yaml"), filepath.Join(project, ".mulgae/local.yaml")
	shared, err := os.ReadFile(sharedPath)
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	config, err := adapterconfig.DecodeSplit(shared, local)
	if err != nil {
		t.Fatal(err)
	}
	config.Project.Kind = adapterconfig.ProjectKindUI
	config.Roles.Security.Enabled = false
	config.Roles.Artist.Enabled, config.Roles.Artist.PrimaryProvider = true, "zcode"
	config.Roles.Artist.Inputs = &adapterconfig.ArtistInputsConfig{TaskPath: "brief.md", DesignSpecGlobs: []string{"figure.png"}}
	shared, local, err = adapterconfig.EncodeSplit(config)
	if err != nil {
		t.Fatal(err)
	}
	binaryfixture.MustWriteTestFile(t, sharedPath, shared)
	binaryfixture.MustWriteTestFile(t, localPath, local)
	binaryfixture.MustWriteTestFile(t, filepath.Join(project, "brief.md"), []byte("Review figure.png.\n"))
	makePNG := func(n int) []byte {
		t.Helper()
		var pngBytes bytes.Buffer
		if err := png.Encode(&pngBytes, image.NewRGBA(image.Rect(0, 0, n, n))); err != nil {
			t.Fatal(err)
		}
		return pngBytes.Bytes()
	}
	original := makePNG(2)
	path := filepath.Join(project, "figure.png")
	binaryfixture.MustWriteTestFile(t, path, original)
	parent := binaryfixture.LoginFixtureCLI(t, binary, project, env, 4, "review", "--workspace", "--roles", "logic,artist")["result"].(map[string]any)
	binaryfixture.MustWriteTestFile(t, path, makePNG(3))
	binaryfixture.WriteFakeGrokFixtureConfig(t, config.Providers.Grok.Executable, "", "")
	child := binaryfixture.LoginFixtureCLI(t, binary, project, env, 0, "review", "--resume-run", parent["run_id"].(string))["result"].(map[string]any)
	id, _ := domain.ParseRunID(child["run_id"].(string))
	root, _ := ports.NewAnchoredRoot(filepath.Join(project, ".mulgae"))
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	store, err := filesystem.NewPublicationStore(validator, adapterruntime.SystemClock{}, adapterruntime.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	service, err := query.NewService(store, validator, ports.PublicationStructuredMemberMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	run, err := service.ResolveRun(t.Context(), root, id)
	if err != nil {
		t.Fatal(err)
	}
	review, err := service.ReadCommitted(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	origin, ok := review.LiveRoleOrigin(domain.RoleArtist)
	if !ok || origin.RunID != parent["run_id"] || origin.PublicationReceipt == nil {
		t.Fatalf("invalid artist origin: %+v", origin)
	}
	live, ok := review.LiveSource()
	if !ok || len(live.BinaryEvidence) != 1 {
		t.Fatalf("missing retained observation: %+v", live)
	}
	item := live.BinaryEvidence[0]
	raster, err := service.ReadCompositeSourceImageArtifact(t.Context(), run, review.FinalSHA256(), live.Identity.SHA256(), item.Side, item.Path, item.ObservationSHA256, item.SHA256)
	if err != nil || !bytes.Equal(raster.Bytes(), original) {
		t.Fatalf("raster changed: %v", err)
	}
	other, ok := review.LiveRoleOrigin(domain.RoleLogic)
	if !ok {
		t.Fatal("missing child provider origin")
	}
	if _, err := service.ReadCompositeSourceImageArtifact(t.Context(), run, review.FinalSHA256(), origin.SourceIdentitySHA256, item.Side, item.Path, other.ExecutionReceipt, item.SHA256); err == nil {
		t.Fatal("raster accepted another role's observation receipt")
	}
	binaryfixture.LoginFixtureCLI(t, binary, project, env, 0, "export", "--run", id.String(), "--output-path", "redacted.zip")
	archive, err := zip.OpenReader(filepath.Join(project, "redacted.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	imageMembers := 0
	for _, member := range archive.File {
		if !strings.HasPrefix(member.Name, "evidence/images/") {
			continue
		}
		imageMembers++
		reader, err := member.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil || !bytes.Equal(content, original) {
			t.Fatalf("redacted raster changed: %v", err)
		}
	}
	if imageMembers != 1 {
		t.Fatalf("unexpected exported images: %d", imageMembers)
	}
}
