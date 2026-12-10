//go:build darwin && arm64

package mulgae

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irootkernel/mulgae/internal/app"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const explicitRootRequestID = "i_01234567-89ab-7cde-8f01-23456789abcd"

// explicitRootReads is one invocation of each read command that accepts
// --project-root.
func explicitRootReads() [][]string {
	return [][]string{
		{"status", "--run", testRunID, "--output", "json"},
		{"inspect", "--run", testRunID, "--output", "json"},
		{"findings", "--run", testRunID, "--severity", "low", "--output", "json"},
		{"read-finding", "--run", testRunID, "--finding", "F001", "--output", "json"},
		{"read-report", "--run", testRunID, "--role", "logic", "--output", "json"},
		{"context", "--output", "json"},
	}
}

// withExplicitRoot places --project-root first, in the middle, or last.
func withExplicitRoot(arguments []string, root string, position int) []string {
	flag := []string{"--project-root", root}
	switch position {
	case 0:
		return append(append([]string{arguments[0]}, flag...), arguments[1:]...)
	case 1:
		middle := 1 + 2*((len(arguments)-1)/4)
		return append(append(append([]string{}, arguments[:middle]...), flag...), arguments[middle:]...)
	default:
		return append(append([]string{}, arguments...), flag...)
	}
}

func TestParseReadCommandsAcceptExplicitProjectRoot(t *testing.T) {
	const root = "/work/explicit"
	for _, arguments := range explicitRootReads() {
		plain, err := Parse(arguments, testProjectRoot, explicitRootRequestID)
		if err != nil {
			t.Fatalf("Parse(%v): %v", arguments, err)
		}
		if got, present := plain.ExplicitProjectRoot(); present || got != "" {
			t.Fatalf("%v: explicit root without flag = %q, %t", arguments, got, present)
		}
		want, _ := plain.RequestJSON()
		for position := range 3 {
			argv := withExplicitRoot(arguments, root, position)
			invocation, err := Parse(argv, testProjectRoot, explicitRootRequestID)
			if err != nil {
				t.Fatalf("Parse(%v): %v", argv, err)
			}
			if invocation.Command() != plain.Command() {
				t.Fatalf("%v: command = %s", argv, invocation.Command())
			}
			if got, present := invocation.ExplicitProjectRoot(); !present || got != root {
				t.Fatalf("%v: explicit root = %q, %t", argv, got, present)
			}
			if got, _ := invocation.RequestJSON(); !bytes.Equal(got, want) {
				t.Fatalf("%v: request JSON changed\n got: %s\nwant: %s", argv, got, want)
			}
		}
	}
}

func TestParseRejectsInvalidExplicitProjectRoot(t *testing.T) {
	for _, arguments := range explicitRootReads() {
		for _, extra := range [][]string{
			{"--project-root", "project"},
			{"--project-root", "/work/project/"},
			{"--project-root", "/work/./project"},
			{"--project-root", "/work/x/../project"},
			{"--project-root", "//work/project"},
			{"--project-root", ""},
			{"--project-root", "/work/pro\x00ject"},
			{"--project-root", "/work/pro\rject"},
			{"--project-root", "/work/pro\nject"},
			{"--project-root", "/work\\project"},
			{"--project-root", "/" + strings.Repeat("a", 4096)},
			{"--project-root", "/work/project", "--project-root", "/work/project"},
			{"--project-root"},
			{"--project-root", "--output"},
			{"--project-root=/work/project"},
		} {
			argv := append(append([]string{}, arguments...), extra...)
			if _, err := Parse(argv, testProjectRoot, explicitRootRequestID); !errors.Is(err, ErrUsage) {
				t.Fatalf("Parse(%q) error = %v, want usage", argv, err)
			}
		}
	}
}

func TestParseKeepsProjectRootOffOtherReads(t *testing.T) {
	digest := "sha256:" + strings.Repeat("1", 64)
	for _, arguments := range [][]string{
		{"report", "--run", testRunID, "--output-path", "report.md"},
		{"review", "--workspace"},
		{"export", "--run", testRunID},
		{"clean", "--dry-run"},
		{"excerpt", "--run", testRunID, "--finding", "F001", "--current-target-sha256", digest},
		{"excerpt", "--run", testRunID, "--finding", "F001", "--source-identity-sha256", digest},
		{"excerpt", "--run", testRunID, "--finding", "F001", "--current-target-sha256", digest, "--evidence-index", "0"},
	} {
		argv := append(append([]string{}, arguments...), "--project-root", testProjectRoot)
		if _, err := Parse(argv, testProjectRoot, explicitRootRequestID); !errors.Is(err, ErrUsage) {
			t.Fatalf("Parse(%v) error = %v, want usage", argv, err)
		}
	}

	// Existing commands keep their lexical rule: an alias spelling parses and
	// admission never applies to them.
	for _, alias := range []string{"/var/folders/xy/project", "/tmp/link-to-project"} {
		for _, arguments := range [][]string{
			{"init"},
			{"providers"},
			{"heartbeat", "--provider", "zcode"},
			{"doctor"},
			{"config", "--mode", "provenance"},
		} {
			flagged, err := Parse(append(append([]string{}, arguments...), "--project-root", alias), testProjectRoot, explicitRootRequestID)
			if err != nil {
				t.Fatalf("%v --project-root %s: %v", arguments, alias, err)
			}
			defaulted, err := Parse(arguments, alias, explicitRootRequestID)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := flagged.RequestJSON()
			want, _ := defaulted.RequestJSON()
			if !bytes.Equal(got, want) || !bytes.Contains(got, []byte(`"project_root":"`+alias+`"`)) {
				t.Fatalf("%v: request JSON = %s, want %s", arguments, got, want)
			}
			if _, explicit := flagged.ExplicitProjectRoot(); explicit {
				t.Fatalf("%v: lexical root became an explicit read root", arguments)
			}
		}
		schema, err := Parse([]string{"schema", "export", testSchemaID, "contracts/result.json", "--project-root", alias}, testProjectRoot, explicitRootRequestID)
		if err != nil {
			t.Fatal(err)
		}
		request, ok := schema.Schema()
		if !ok || request.ProjectRoot() != alias {
			t.Fatalf("schema export root = %q, %t", request.ProjectRoot(), ok)
		}
		if _, explicit := schema.ExplicitProjectRoot(); explicit {
			t.Fatal("schema root became an explicit read root")
		}
	}
}

type explicitRootResolver struct {
	canonical string
	err       error
	calls     []string
}

func (resolver *explicitRootResolver) resolve(root string) (ports.AnchoredRoot, error) {
	resolver.calls = append(resolver.calls, root)
	if resolver.err != nil {
		return ports.AnchoredRoot{}, resolver.err
	}
	return ports.NewAnchoredRoot(resolver.canonical)
}

func (resolver *explicitRootResolver) dependencies(dependencies *Dependencies) {
	dependencies.ResolveProjectRoot = resolver.resolve
}

const explicitRootUsageStderr = "mulgae: invalid command usage\nhint: run mulgae help workflows\n"

func assertNoExplicitRootEcho(t *testing.T, result Result, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if bytes.Contains(result.Stdout(), []byte(path)) || bytes.Contains(result.Stderr(), []byte(path)) {
			t.Fatalf("output echoes %q: stdout %q stderr %q", path, result.Stdout(), result.Stderr())
		}
	}
}

func TestApplicationAdmitsOnlyCanonicalExplicitProjectRoot(t *testing.T) {
	root := byteIdenticalTempRoot(t)
	other := byteIdenticalTempRoot(t)
	alias := filepath.Join(other, "alias")
	internal := errorResult(requestedExit(domain.FailureInternal), humanFailureMessage(domain.FailureInternal))
	for _, arguments := range explicitRootReads() {
		for _, format := range []string{"json", "human"} {
			argv := append(append([]string{}, arguments[:len(arguments)-1]...), format, "--project-root", root)
			t.Run(strings.Join(argv[:1], "")+"/"+format, func(t *testing.T) {
				// Exact canonical root: the reads use it, never the default.
				exact := &explicitRootResolver{canonical: root}
				fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, exact.dependencies)
				result := fixture.application.Run(context.Background(), argv, other)
				if result.ExitCode() != app.ExitCodeSuccess || len(exact.calls) != 1 || exact.calls[0] != root {
					t.Fatalf("exact root: exit %d calls %v stderr %q", result.ExitCode(), exact.calls, result.Stderr())
				}
				assertByteIdenticalReadRoots(t, fixture, root)
				assertNoExplicitRootEcho(t, result, root, other)

				// A different canonical spelling and a resolver error are
				// usage failures before any request is frozen.
				for _, resolver := range []*explicitRootResolver{{canonical: alias}, {err: errors.New("lstat " + alias + ": no such file")}} {
					fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, resolver.dependencies)
					result := fixture.application.Run(context.Background(), argv, other)
					if result.ExitCode() != app.ExitCodeUsage || len(result.Stdout()) != 0 || string(result.Stderr()) != explicitRootUsageStderr {
						t.Fatalf("rejected root: exit %d stdout %q stderr %q", result.ExitCode(), result.Stdout(), result.Stderr())
					}
					if roots := fixture.recordedRoots(); len(roots) != 0 {
						t.Fatalf("rejected root reached reads: %v", roots)
					}
					assertNoExplicitRootEcho(t, result, root, other, alias)
				}

				// Without a resolver an explicit root fails closed.
				fixture = byteIdenticalReadApplication(t, byteIdenticalPublished, nil)
				result = fixture.application.Run(context.Background(), argv, other)
				if result.ExitCode() != app.ExitCodeInternal || len(result.Stdout()) != 0 || !bytes.Equal(result.Stderr(), internal.Stderr()) {
					t.Fatalf("unwired resolver: exit %d stdout %q stderr %q", result.ExitCode(), result.Stdout(), result.Stderr())
				}
				if roots := fixture.recordedRoots(); len(roots) != 0 {
					t.Fatalf("unwired resolver reached reads: %v", roots)
				}
			})
		}
	}

	// Without the flag the resolver is never consulted.
	for _, arguments := range explicitRootReads() {
		resolver := &explicitRootResolver{canonical: other}
		fixture := byteIdenticalReadApplication(t, byteIdenticalPublished, resolver.dependencies)
		if result := fixture.application.Run(context.Background(), arguments, root); result.ExitCode() != app.ExitCodeSuccess || len(resolver.calls) != 0 {
			t.Fatalf("%v: exit %d resolver calls %v", arguments, result.ExitCode(), resolver.calls)
		}
		assertByteIdenticalReadRoots(t, fixture, root)
	}
}

func TestByteIdenticalReadGoldensWithExplicitProjectRoot(t *testing.T) {
	goldens := newByteIdenticalGoldens(t, "reads")
	if goldens.capture != "" {
		t.Skip("capture mode belongs to TestByteIdenticalReadGoldens at 522dbbc")
	}
	for _, test := range byteIdenticalReadCases() {
		t.Run(test.golden, func(t *testing.T) {
			root := byteIdenticalTempRoot(t)
			other := byteIdenticalTempRoot(t)
			baseline := byteIdenticalReadApplication(t, test.variant, nil).application.Run(context.Background(), test.arguments, root)
			var first Result
			for position := range 3 {
				resolver := &explicitRootResolver{canonical: root}
				fixture := byteIdenticalReadApplication(t, test.variant, resolver.dependencies)
				result := fixture.application.Run(context.Background(), withExplicitRoot(test.arguments, root, position), other)
				if result.ExitCode() != test.exit || result.ExitCode() != baseline.ExitCode() ||
					!bytes.Equal(result.Stdout(), baseline.Stdout()) || !bytes.Equal(result.Stderr(), baseline.Stderr()) {
					t.Fatalf("position %d: exit %d stdout %q stderr %q; without flag exit %d stdout %q stderr %q",
						position, result.ExitCode(), result.Stdout(), result.Stderr(), baseline.ExitCode(), baseline.Stdout(), baseline.Stderr())
				}
				if len(resolver.calls) != 1 {
					t.Fatalf("resolver calls = %v", resolver.calls)
				}
				assertByteIdenticalReadRoots(t, fixture, root)
				assertNoExplicitRootEcho(t, result, root, other)
				if position == 0 {
					first = result
				}
			}
			goldens.check(t, test.golden, first.Stdout())
		})
	}
	goldens.complete(t)
}
