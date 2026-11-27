package architecture

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const mcpBackendSource = "internal/composition/mcp_backend.go"

func importNamespace(imported, root string) bool {
	return imported == root || strings.HasPrefix(imported, root+"/")
}

// walkOwnershipSources deliberately includes inactive and ignore-tagged files.
// The older general dependency check retains its separate build-ignore policy.
func walkOwnershipSources(files fs.FS, visit func(string, *ast.File) error) error {
	return fs.WalkDir(files, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := fs.ReadFile(files, path)
		if err != nil {
			return err
		}
		// Keep the parser's ordinary object resolution for lexical shadowing.
		file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("%s: parse source: %w", path, err)
		}
		return visit(path, file)
	})
}

func establishedOwnershipViolations(files fs.FS) ([]string, error) {
	var violations []string
	err := walkOwnershipSources(files, func(path string, file *ast.File) error {
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if strings.HasPrefix(path, "internal/app/") {
				for _, outward := range []string{"adapters", "builtin", "entrypoint", "composition"} {
					if importNamespace(imported, modulePath+"internal/"+outward) {
						violations = append(violations, path+": app-outward: "+strconv.Quote(imported))
					}
				}
			}
			if strings.HasPrefix(path, "internal/ports/") {
				for _, outward := range []string{"app", "adapters", "entrypoint", "composition"} {
					if importNamespace(imported, modulePath+"internal/"+outward) {
						violations = append(violations, path+": ports-outward: "+strconv.Quote(imported))
					}
				}
			}
			if (strings.HasPrefix(path, "internal/app/") || strings.HasPrefix(path, "internal/domain/")) && imported == "os/user" {
				violations = append(violations, path+": native-account-capability: "+strconv.Quote(imported))
			}
		}
		return nil
	})
	return violations, err
}

func ownershipImportBindings(file *ast.File) (map[string]string, error) {
	bindings := make(map[string]string)
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		name := imported[strings.LastIndex(imported, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." || name == "_" {
			continue
		}
		if _, exists := bindings[name]; exists {
			return nil, fmt.Errorf("ambiguous import qualifier %q", name)
		}
		bindings[name] = imported
	}
	return bindings, nil
}

func ownershipUnparen(expression ast.Expr) ast.Expr {
	for {
		parenthesized, ok := expression.(*ast.ParenExpr)
		if !ok {
			return expression
		}
		expression = parenthesized.X
	}
}

func ownershipQualifier(expression ast.Expr, bindings map[string]string) string {
	identifier, ok := ownershipUnparen(expression).(*ast.Ident)
	if !ok || identifier.Obj != nil {
		return ""
	}
	return bindings[identifier.Name]
}

func typedReviewRequestViolations(files fs.FS) ([]string, error) {
	var violations []string
	declarations := 0
	err := walkOwnershipSources(files, func(path string, file *ast.File) error {
		relative, inside := strings.CutPrefix(path, "internal/entrypoint/mulgae/")
		if !inside || strings.Contains(relative, "/") || file.Name.Name != "mulgae" {
			return nil
		}
		bindings, err := ownershipImportBindings(file)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, declaration := range file.Decls {
			group, ok := declaration.(*ast.GenDecl)
			if !ok || group.Tok != token.TYPE {
				continue
			}
			for _, spec := range group.Specs {
				typeSpec := spec.(*ast.TypeSpec)
				if typeSpec.Name.Name != "ReviewRequest" {
					continue
				}
				declarations++
				target, qualified := ownershipUnparen(typeSpec.Type).(*ast.SelectorExpr)
				if !typeSpec.Assign.IsValid() || !qualified || target.Sel.Name != "Request" || ownershipQualifier(target.X, bindings) != modulePath+"internal/app/reviewrun" {
					violations = append(violations, path+": request-alias: expected direct application reviewrun.Request alias")
				}
			}
		}
		return nil
	})
	if err == nil && declarations != 1 {
		violations = append(violations, fmt.Sprintf("internal/entrypoint/mulgae: request-alias: expected one declaration, found %d", declarations))
	}
	return violations, err
}

func mcpCLIImportViolations(files fs.FS) ([]string, error) {
	var violations []string
	foundBackend := false
	err := walkOwnershipSources(files, func(path string, file *ast.File) error {
		if path == mcpBackendSource {
			foundBackend = true
		} else if !strings.HasPrefix(path, "internal/entrypoint/mcp/") {
			return nil
		}
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if importNamespace(imported, modulePath+"internal/entrypoint/mulgae") {
				violations = append(violations, path+": mcp-cli-import: "+strconv.Quote(imported))
			}
		}
		return nil
	})
	if err == nil && !foundBackend {
		err = fmt.Errorf("%s: missing protected source", mcpBackendSource)
	}
	return violations, err
}

func TestEstablishedOwnershipDependencyDirection(t *testing.T) {
	violations, err := establishedOwnershipViolations(os.DirFS(repositoryRoot(t)))
	requireOwnershipViolations(t, violations, err)
}

func TestTypedReviewRequestOwnership(t *testing.T) {
	violations, err := typedReviewRequestViolations(os.DirFS(repositoryRoot(t)))
	requireOwnershipViolations(t, violations, err)
}

func TestMCPCLIImportOwnership(t *testing.T) {
	violations, err := mcpCLIImportViolations(os.DirFS(repositoryRoot(t)))
	requireOwnershipViolations(t, violations, err)
}

func requireOwnershipViolations(t *testing.T, got []string, err error, want ...string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Fatalf("ownership violations = %q, want %q", got, want)
	}
}

func ownershipImportFixture(path, header, alias, imported string) fstest.MapFS {
	return fstest.MapFS{path: {Data: []byte(header + "package example\nimport " + alias + " " + strconv.Quote(imported) + "\n")}}
}

func TestEstablishedOwnershipDependencyControls(t *testing.T) {
	for _, owner := range []string{"app", "ports"} {
		outward := []string{"adapters", "builtin", "entrypoint", "composition"}
		if owner == "ports" {
			outward = []string{"app", "adapters", "entrypoint", "composition"}
		}
		for _, target := range outward {
			for _, suffix := range []string{"", "/selected"} {
				for _, alias := range []string{"", "renamed", "_", "."} {
					name := owner + "/" + target + suffix + "/" + alias
					t.Run(name, func(t *testing.T) {
						path := "internal/" + owner + "/selected.go"
						positive := ownershipImportFixture(path, "", alias, "context")
						got, err := establishedOwnershipViolations(positive)
						requireOwnershipViolations(t, got, err)
						imported := modulePath + "internal/" + target + suffix
						got, err = establishedOwnershipViolations(ownershipImportFixture(path, "", alias, imported))
						requireOwnershipViolations(t, got, err, path+": "+owner+"-outward: "+strconv.Quote(imported))
					})
				}
			}
		}
	}
	for _, owner := range []string{"app", "domain"} {
		t.Run(owner+"/native-account", func(t *testing.T) {
			path := "internal/" + owner + "/account.go"
			got, err := establishedOwnershipViolations(ownershipImportFixture(path, "", "_", "context"))
			requireOwnershipViolations(t, got, err)
			got, err = establishedOwnershipViolations(ownershipImportFixture(path, "", "_", "os/user"))
			requireOwnershipViolations(t, got, err, path+": native-account-capability: \"os/user\"")
		})
	}
	for _, header := range []string{"//go:build ignore\n\n", "//go:build windows\n\n"} {
		t.Run(header, func(t *testing.T) {
			path := "internal/app/tagged_windows.go"
			got, err := establishedOwnershipViolations(ownershipImportFixture(path, header, "_", "context"))
			requireOwnershipViolations(t, got, err)
			imported := modulePath + "internal/composition"
			got, err = establishedOwnershipViolations(ownershipImportFixture(path, header, "_", imported))
			requireOwnershipViolations(t, got, err, path+": app-outward: "+strconv.Quote(imported))
		})
	}
	for _, test := range []struct{ path, imported string }{
		{"internal/app/selected.go", modulePath + "internal/ports"},
		{"internal/app/selected.go", modulePath + "internal/app/reviewrun"},
		{"internal/app/selected.go", "net/url"},
		{"internal/app/selected.go", "io/fs"},
		{"internal/app/selected.go", "path/filepath"},
		{"internal/app/selected.go", modulePath + "internal/compositionish"},
		{"internal/app/selected.go", "example.org/internal/composition"},
		{"internal/app/selected_test.go", modulePath + "internal/adapters/filesystem"},
		{"internal/adapters/environment/account.go", "os/user"},
		{"internal/adapters/filesystem/selected.go", modulePath + "internal/adapters/workspace"},
		{"internal/ports/selected.go", modulePath + "internal/domain"},
		{"internal/appish/selected.go", modulePath + "internal/adapters"},
	} {
		t.Run(test.path+"/"+test.imported, func(t *testing.T) {
			got, err := establishedOwnershipViolations(ownershipImportFixture(test.path, "", "_", test.imported))
			requireOwnershipViolations(t, got, err)
		})
	}
}

func TestTypedReviewRequestOwnershipControls(t *testing.T) {
	const path = "internal/entrypoint/mulgae/moved_request.go"
	valid := "package mulgae\nimport owned " + strconv.Quote(modulePath+"internal/app/reviewrun") + "\ntype ReviewRequest = owned.Request\n"
	for _, test := range []struct {
		name, source string
		want         []string
	}{
		{"alias in another file", valid, nil},
		{"default qualifier", strings.Replace(strings.ReplaceAll(valid, "owned", "reviewrun"), "import reviewrun ", "import ", 1), nil},
		{"defined type", strings.Replace(valid, " = ", " ", 1), []string{path + ": request-alias: expected direct application reviewrun.Request alias"}},
		{"wrong owner", strings.Replace(valid, "internal/app/reviewrun", "internal/entrypoint/other", 1), []string{path + ": request-alias: expected direct application reviewrun.Request alias"}},
		{"wrong type", strings.Replace(valid, "owned.Request", "owned.RequestInput", 1), []string{path + ": request-alias: expected direct application reviewrun.Request alias"}},
		{"additional alias", valid + "type Other = owned.Request\n", nil},
		{"local alias target", strings.Replace(valid, "= owned.Request", "= Other", 1) + "type Other = owned.Request\n", []string{path + ": request-alias: expected direct application reviewrun.Request alias"}},
		{"dot alias target", strings.Replace(strings.Replace(valid, "import owned ", "import . ", 1), "owned.Request", "Request", 1), []string{path + ": request-alias: expected direct application reviewrun.Request alias"}},
		{"only a comment", "package mulgae\n// type ReviewRequest = reviewrun.Request\n", []string{"internal/entrypoint/mulgae: request-alias: expected one declaration, found 0"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := typedReviewRequestViolations(fstest.MapFS{path: {Data: []byte(valid)}})
			requireOwnershipViolations(t, got, err)
			got, err = typedReviewRequestViolations(fstest.MapFS{path: {Data: []byte(test.source)}})
			requireOwnershipViolations(t, got, err, test.want...)
		})
	}
	t.Run("duplicate", func(t *testing.T) {
		files := fstest.MapFS{path: {Data: []byte(valid)}}
		got, err := typedReviewRequestViolations(files)
		requireOwnershipViolations(t, got, err)
		files["internal/entrypoint/mulgae/duplicate.go"] = &fstest.MapFile{Data: []byte(valid)}
		got, err = typedReviewRequestViolations(files)
		requireOwnershipViolations(t, got, err, "internal/entrypoint/mulgae: request-alias: expected one declaration, found 2")
	})
	t.Run("test declaration excluded", func(t *testing.T) {
		got, err := typedReviewRequestViolations(fstest.MapFS{path: {Data: []byte(valid)}})
		requireOwnershipViolations(t, got, err)
		got, err = typedReviewRequestViolations(fstest.MapFS{"internal/entrypoint/mulgae/request_test.go": {Data: []byte(valid)}})
		requireOwnershipViolations(t, got, err, "internal/entrypoint/mulgae: request-alias: expected one declaration, found 0")
	})
	t.Run("nested package excluded", func(t *testing.T) {
		files := fstest.MapFS{
			path: {Data: []byte(valid)},
			"internal/entrypoint/mulgae/nested/request.go": {Data: []byte("package mulgae\ntype ReviewRequest struct{}\n")},
		}
		got, err := typedReviewRequestViolations(files)
		requireOwnershipViolations(t, got, err)
	})
	t.Run("ambiguous alias import", func(t *testing.T) {
		files := fstest.MapFS{path: {Data: []byte(valid)}}
		got, err := typedReviewRequestViolations(files)
		requireOwnershipViolations(t, got, err)
		files[path].Data = []byte(strings.Replace(valid, "type ReviewRequest", "import owned \"context\"\ntype ReviewRequest", 1))
		got, err = typedReviewRequestViolations(files)
		if err == nil || err.Error() != path+": ambiguous import qualifier \"owned\"" || len(got) != 0 {
			t.Fatalf("inspection = %q, %v; want ambiguous alias import only", got, err)
		}
	})
	for _, header := range []string{"//go:build ignore\n\n", "//go:build windows\n\n"} {
		t.Run("tagged alias/"+header, func(t *testing.T) {
			got, err := typedReviewRequestViolations(fstest.MapFS{path: {Data: []byte(header + valid)}})
			requireOwnershipViolations(t, got, err)
			invalid := strings.Replace(valid, " = ", " ", 1)
			got, err = typedReviewRequestViolations(fstest.MapFS{path: {Data: []byte(header + invalid)}})
			requireOwnershipViolations(t, got, err, path+": request-alias: expected direct application reviewrun.Request alias")
		})
	}
}

func TestMCPCLIImportControls(t *testing.T) {
	const cli = modulePath + "internal/entrypoint/mulgae"
	const entrypoint = "internal/entrypoint/mcp/review.go"
	type importControl struct {
		name, path, header, alias, imported string
		blocked                             bool
	}
	controls := []importControl{
		{name: "app service", path: mcpBackendSource, imported: modulePath + "internal/app/reviewrun"},
		{name: "plain", path: mcpBackendSource, imported: cli, blocked: true},
		{name: "alias", path: mcpBackendSource, alias: "renamed", imported: cli, blocked: true},
		{name: "dot", path: mcpBackendSource, alias: ".", imported: cli, blocked: true},
		{name: "blank", path: mcpBackendSource, alias: "_", imported: cli, blocked: true},
		{name: "descendant", path: mcpBackendSource, imported: cli + "/support", blocked: true},
		{name: "lookalike", path: mcpBackendSource, imported: cli + "tool"},
		{name: "inactive backend", path: mcpBackendSource, header: "//go:build ignored_platform\n\n", imported: cli, blocked: true},
		{name: "ignore tagged", path: "internal/entrypoint/mcp/ignore.go", header: "//go:build ignore\n\n", imported: cli, blocked: true},
		{name: "test-only", path: "internal/entrypoint/mcp/allowed_test.go", imported: cli},
		{name: "CLI bootstrap", path: "internal/composition/run.go", imported: cli},
	}
	for _, alias := range []struct{ name, prefix string }{{"plain", ""}, {"named", "renamed"}, {"dot", "."}, {"blank", "_"}} {
		for _, target := range []struct{ name, suffix string }{{"direct", ""}, {"descendant", "/support"}} {
			controls = append(controls, importControl{
				name: "MCP entrypoint/" + alias.name + "/" + target.name, path: entrypoint,
				alias: alias.prefix, imported: cli + target.suffix, blocked: true,
			})
		}
	}
	for _, test := range controls {
		t.Run(test.name, func(t *testing.T) {
			files := ownershipImportFixture(test.path, test.header, test.alias, test.imported)
			if _, ok := files[mcpBackendSource]; !ok {
				files[mcpBackendSource] = &fstest.MapFile{Data: []byte("package composition\n")}
			}
			got, err := mcpCLIImportViolations(files)
			if test.blocked {
				requireOwnershipViolations(t, got, err, test.path+": mcp-cli-import: "+strconv.Quote(test.imported))
			} else {
				requireOwnershipViolations(t, got, err)
			}
		})
	}
}

func TestOwnershipInspectionFailures(t *testing.T) {
	got, err := mcpCLIImportViolations(fstest.MapFS{})
	if err == nil || err.Error() != mcpBackendSource+": missing protected source" || len(got) != 0 {
		t.Fatalf("missing backend inspection = %q, %v", got, err)
	}
	for _, scan := range []struct {
		name string
		run  func(fs.FS) ([]string, error)
	}{
		{"dependencies", establishedOwnershipViolations},
		{"request", typedReviewRequestViolations},
		{"MCP", mcpCLIImportViolations},
	} {
		t.Run("malformed/"+scan.name, func(t *testing.T) {
			files := fstest.MapFS{
				mcpBackendSource:                        &fstest.MapFile{Data: []byte("package composition\n")},
				"internal/entrypoint/mulgae/request.go": &fstest.MapFile{Data: []byte("package mulgae\nimport r " + strconv.Quote(modulePath+"internal/app/reviewrun") + "\ntype ReviewRequest = r.Request\n")},
			}
			got, err := scan.run(files)
			requireOwnershipViolations(t, got, err)
			files["bad.go"] = &fstest.MapFile{Data: []byte("package")}
			got, err = scan.run(files)
			if err == nil || !strings.HasPrefix(err.Error(), "bad.go: parse source: ") || len(got) != 0 {
				t.Fatalf("inspection = %q, %v; want malformed-source error only", got, err)
			}
		})
	}
}
