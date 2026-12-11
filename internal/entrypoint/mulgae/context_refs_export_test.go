package mulgae

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app/evidence"
	"github.com/irootkernel/mulgae/internal/app/publication"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

// contextRefsExport publishes one ordinary no-change candidate in a fresh
// deterministic store, with manifest v7 and an empty refs list when v7 is
// set and manifest v6 otherwise, and exports it. It returns the export
// manifest, every bundle member by name, the committed manifest bytes, and
// the bundle bytes.
func contextRefsExport(t *testing.T, v7 bool) (string, map[string]string, string, string) {
	t.Helper()
	ctx := t.Context()
	fixture := newG008RealE2EFixture(t)
	session, _ := domain.ParseSessionID("s_018f0d1a-0000-7000-8000-000000000001")
	runID, _ := domain.ParseRunID("r_018f0d1a-0000-7000-8000-000000000002")
	selector, _ := ports.NewLiveSourceSelector(domain.LiveSourceWorkspace, "")
	target, _ := ports.NewLiveSourceTarget(selector, ports.GitObjectID{}, ports.GitObjectID{}, false, nil)
	identity, _ := evidence.NewLiveSourceIdentity(target)
	candidate, err := publication.PrepareLiveNoChangeCandidate(session, runID, target, []domain.Role{domain.RoleLogic, domain.RoleSecurity}, domain.SeverityHigh, publication.LiveProductionProvenance{
		BuildProduct: "mulgae", BuildVersion: "test", BuildCommit: "0123456789abcdef", SourceIdentitySHA256: identity.SHA256(), SourceTerminalReceipt: "source-terminal:v1:sha256:" + strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if candidate, err = publication.WithSelectiveRecovery(candidate, nil); err != nil {
		t.Fatal(err)
	}
	if v7 {
		if candidate, err = publication.WithContextRefs(candidate, domain.ConstrainedContextRefs{}); err != nil {
			t.Fatal(err)
		}
	}
	published, err := fixture.publisher.PublishLiveNext(ctx, fixture.root, candidate)
	if err != nil || published.Decision().Authority() != domain.PublicationAuthorityP2 {
		t.Fatalf("publish: %v", err)
	}
	run, err := fixture.queries.ResolveRun(ctx, fixture.root, runID)
	if err != nil {
		t.Fatal(err)
	}
	committed, err := fixture.queries.ReadCommitted(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := NewRedactedExportService(fixture.queries, mustG008RealExportInstaller(t, fixture), fixture.clock, fixture.ids)
	if err != nil {
		t.Fatal(err)
	}
	projectRoot, _ := ports.NewAnchoredRoot(filepath.Dir(fixture.root.String()))
	result, err := exports.ExportRedactedRun(ctx, RedactedExportRequest{ProjectRoot: projectRoot, ArtifactRoot: fixture.root, RunID: runID.String(), OutputPath: "exports/live.zip", Redacted: true})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(projectRoot.String(), result.ExportManifestURI))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile(filepath.Join(projectRoot.String(), result.BundleURI))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.OpenReader(filepath.Join(projectRoot.String(), result.BundleURI))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	members := map[string]string{}
	for _, file := range reader.File {
		body, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(body)
		body.Close()
		if err != nil {
			t.Fatal(err)
		}
		members[file.Name] = string(data)
	}
	return string(manifest), members, string(committed.ManifestBytes()), string(bundle)
}

// TestIntegrationContextRefsExportV7WithoutRefsEqualsV6 is the export part of
// I-8. The same no-change candidate exported as manifest v6 and as manifest
// v7 with an empty refs list gives the same member set and equal members and
// export manifest, once the §3.4 export values are normalized: the run
// manifest version wherever it is named (run.json schema_version and
// schemas.json), the manifest digest (review.json source_hashes[0] and
// immutable_source.run_manifest_ref.sha256), the context_refs member, and the
// member digests of the members those values change, and the bundle digest
// (the bundle receipt). Each exempt value is asserted to differ.
func TestIntegrationContextRefsExportV7WithoutRefsEqualsV6(t *testing.T) {
	manifestV6, membersV6, runManifestV6, bundleV6 := contextRefsExport(t, false)
	manifestV7, membersV7, runManifestV7, bundleV7 := contextRefsExport(t, true)
	if !strings.Contains(runManifestV6, `"schema_version":"mulgae-run-manifest.v6"`) || strings.Contains(runManifestV6, "context_refs") ||
		!strings.Contains(runManifestV7, `"schema_version":"mulgae-run-manifest.v7"`) || !strings.Contains(runManifestV7, `"context_refs":[]`) {
		t.Fatal("published manifests are not v6 without refs and v7 with an empty refs list")
	}
	digest := func(value string) string { return strings.TrimPrefix(g008RealTargetHash([]byte(value)), "sha256:") }
	replacements := []string{
		digest(runManifestV6), "<run-manifest-sha256>", digest(runManifestV7), "<run-manifest-sha256>",
		"mulgae-run-manifest.v6", "<run-manifest>", "mulgae-run-manifest.v7", "<run-manifest>",
		`"context_refs":[],`, "", `,"context_refs":[]`, "",
	}
	if digest(runManifestV6) == digest(runManifestV7) || digest(bundleV6) == digest(bundleV7) ||
		!strings.Contains(manifestV6, digest(runManifestV6)) || !strings.Contains(manifestV7, digest(runManifestV7)) ||
		!strings.Contains(manifestV6, digest(bundleV6)) || !strings.Contains(manifestV7, digest(bundleV7)) {
		t.Fatal("exempt run manifest or bundle digests are unchanged or unbound")
	}
	replacements = append(replacements, digest(bundleV6), "<bundle-sha256>", digest(bundleV7), "<bundle-sha256>")
	names := make([]string, 0, len(membersV6))
	var changed []string
	for name, body := range membersV6 {
		names = append(names, name)
		if other, ok := membersV7[name]; ok && other != body {
			replacements = append(replacements, digest(body), "<member-sha256:"+name+">", digest(other), "<member-sha256:"+name+">")
			changed = append(changed, name)
		}
	}
	sort.Strings(names)
	sort.Strings(changed)
	if len(membersV6) != len(membersV7) || strings.Join(changed, ",") != "review.json,run.json,schemas.json" {
		t.Fatalf("member sets differ or the exempt values changed other members: %d, %d, changed %v", len(membersV6), len(membersV7), changed)
	}
	normalize := strings.NewReplacer(replacements...).Replace
	for _, name := range names {
		other, ok := membersV7[name]
		if !ok {
			t.Errorf("member %s is missing from the v7 export", name)
			continue
		}
		if normalize(membersV6[name]) != normalize(other) {
			t.Errorf("member %s differs beyond the exempt values:\nv6 %s\nv7 %s", name, normalize(membersV6[name]), normalize(other))
		}
	}
	if normalize(manifestV6) != normalize(manifestV7) {
		t.Errorf("export manifest differs beyond the exempt values:\nv6 %s\nv7 %s", normalize(manifestV6), normalize(manifestV7))
	}
	t.Logf("%d members %v, exempt values in %v", len(names), names, changed)
}
