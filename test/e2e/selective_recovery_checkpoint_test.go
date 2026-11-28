//go:build darwin && arm64

package e2e

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/filesystem"
	"github.com/irootkernel/mulgae/internal/adapters/jsonschema"
	adapterruntime "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/app/query"
	"github.com/irootkernel/mulgae/internal/builtin"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

func TestIntegrationSelectiveRecoveryCheckpoint(t *testing.T) {
	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	project, environment, log := newQualificationIsolationFixture(t, source, binary, "probe-login-blocked-drain", "", "", "logic")
	ordinary := loginFixtureCLI(t, binary, project, environment, 4, "review", "--workspace", "--roles", "logic,security")
	run := ordinary["result"].(map[string]any)
	runID := run["run_id"].(string)
	support := filepath.Join(project, ".mulgae", run["session_id"].(string), runID, "support", "selective-recovery.json")
	member, err := os.ReadFile(support)
	if err != nil || !strings.Contains(string(member), `"schema_version":"mulgae-selective-recovery.v1"`) {
		t.Fatalf("ordinary review omitted recovery metadata: %v", err)
	}
	root, _ := ports.NewAnchoredRoot(filepath.Join(project, ".mulgae"))
	id, _ := domain.ParseRunID(runID)
	validator, err := jsonschema.New(t.Context(), builtin.NewCatalog())
	if err != nil {
		t.Fatal(err)
	}
	store, err := filesystem.NewPublicationStore(validator, adapterruntime.SystemClock{}, adapterruntime.NewUUIDv7Generator(), filesystem.NewSecureWriter())
	if err != nil {
		t.Fatal(err)
	}
	err = store.WithResumePreflightStore(t.Context(), root, func(view filesystem.ResumePreflightStore) error {
		service, err := query.NewService(view, validator, ports.PublicationStructuredMemberMaxBytes)
		if err != nil {
			return err
		}
		parent, err := service.ReadResumeParent(t.Context(), root, id)
		if err != nil {
			return err
		}
		if !parent.Receipt.Valid() || len(parent.Accepted) != 1 || parent.Accepted[0] != domain.RoleLogic ||
			len(parent.Pending) != 1 || parent.Pending[0] != domain.RoleSecurity {
			t.Fatal("verified parent lost its pending or retained roles")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read-only parent verification: %v", err)
	}
	readLog := func() string {
		t.Helper()
		raw, err := os.ReadFile(log + ".panes")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	originalLog := readLog()
	for _, args := range [][]string{{"help"}, {"help", "quickstart", "--output", "json"}, {"schema", "show", "https://mulgae.local/schemas/mulgae-command-result.v26.schema.json"}} {
		command := exec.CommandContext(t.Context(), binary, args...)
		command.Dir, command.Env = project, environment
		raw, err := command.CombinedOutput()
		if err != nil || strings.Contains(string(raw), "--resume-run") || strings.Contains(string(raw), "resume_run_id") || strings.Contains(string(raw), "selective_recovery") {
			t.Fatalf("unexpected public CLI discovery for %v: %v", args, err)
		}
	}
	for _, flags := range [][]string{{}, {"--workspace"}, {"--preflight"}, {"--workspace", "--preflight"}} {
		args := append([]string{"review", "--resume-run", runID}, flags...)
		command := exec.CommandContext(t.Context(), binary, args...)
		command.Dir, command.Env = project, environment
		if err := command.Run(); err == nil || command.ProcessState == nil || command.ProcessState.ExitCode() != 2 {
			t.Fatalf("public CLI accepted resume request: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	client := startCoordinationMCP(t, ctx, binary, project, environment)
	for _, method := range []string{"tools/list", "get_context"} {
		var raw []byte
		var err error
		if method == "tools/list" {
			raw, err = client.rpc(method, map[string]any{})
		} else {
			var result map[string]any
			result, err = client.tool(method, map[string]any{})
			raw, _ = json.Marshal(result)
		}
		if err != nil || strings.Contains(string(raw), "resume_run_id") || strings.Contains(string(raw), "selective_recovery") {
			t.Fatalf("unexpected public MCP discovery for %s: %v", method, err)
		}
	}
	for _, tool := range []string{"preflight_review", "run_review", "start_review"} {
		for _, ordinary := range []bool{false, true} {
			input := map[string]any{"resume_run_id": runID}
			if ordinary {
				input["target"] = map[string]any{"kind": "workspace"}
			}
			result, err := client.tool(tool, input)
			if err == nil && result["outcome"] != "error" || result["invocation_id"] != nil {
				t.Fatalf("public MCP accepted %s: %#v / %v", tool, result, err)
			}
		}
	}
	if originalLog != readLog() {
		t.Fatal("rejected resume reached a provider")
	}
}
