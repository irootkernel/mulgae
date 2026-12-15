package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// productionGoFiles parses every non-test Go file of the module, keyed by its
// slash-separated path from the repository root.
func productionGoFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	root := repositoryRoot(t)
	files := map[string]*ast.File{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mulgae", ".gaori", ".podway", "testdata", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(relative)] = file
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// TestAmbientContextAccessIsConfined is U-16: the ambient variable name is
// written once, referenced only by the capture seam and the diagnostic
// renderer, and only the seam touches the process environment with it.
func TestAmbientContextAccessIsConfined(t *testing.T) {
	const (
		declaration = "internal/entrypoint/mulgae/ambient_context.go"
		seam        = "internal/composition/run.go"
	)
	declared := 0
	for path, file := range productionGoFiles(t) {
		var function string
		ast.Inspect(file, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.FuncDecl:
				function = value.Name.Name
			case *ast.BasicLit:
				if value.Kind == token.STRING {
					text, _ := strconv.Unquote(value.Value)
					if strings.Contains(text, "AQUARIUM_") {
						if path != declaration || text != "AQUARIUM_CONTEXT" {
							t.Errorf("%s: an AQUARIUM_ literal outside the AmbientContextVariable declaration", path)
						}
						declared++
					}
				}
			case *ast.Ident:
				if value.Name != "AmbientContextVariable" {
					return true
				}
				if path != declaration && !(path == seam && function == "captureAmbientContext") {
					t.Errorf("%s: AmbientContextVariable referenced in %s", path, function)
				}
			case *ast.CallExpr:
				selector, ok := value.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := selector.X.(*ast.Ident)
				if !ok || pkg.Name != "os" && pkg.Name != "syscall" {
					return true
				}
				switch selector.Sel.Name {
				case "Getenv", "LookupEnv", "Setenv", "Unsetenv":
					for _, argument := range value.Args {
						if mentionsAmbientName(argument) && !(path == seam && function == "captureAmbientContext") {
							t.Errorf("%s: %s.%s of the ambient variable outside captureAmbientContext", path, pkg.Name, selector.Sel.Name)
						}
					}
				}
			}
			return true
		})
		// A function that filters the environment by the ambient name must be
		// the seam.
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			environ, named := false, false
			ast.Inspect(function.Body, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					if pkg, ok := selector.X.(*ast.Ident); ok && (pkg.Name == "os" || pkg.Name == "syscall") && selector.Sel.Name == "Environ" {
						environ = true
					}
				}
				if expression, ok := node.(ast.Expr); ok && mentionsAmbientName(expression) {
					named = true
				}
				return true
			})
			if environ && named && !(path == seam && function.Name.Name == "captureAmbientContext") {
				t.Errorf("%s: %s filters the environment by the ambient variable", path, function.Name.Name)
			}
		}
	}
	if declared != 1 {
		t.Errorf("found %d AQUARIUM_ literals, want only the AmbientContextVariable declaration", declared)
	}
}

func mentionsAmbientName(expression ast.Expr) bool {
	found := false
	ast.Inspect(expression, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.Ident:
			found = found || value.Name == "AmbientContextVariable"
		case *ast.BasicLit:
			found = found || value.Kind == token.STRING && strings.Contains(value.Value, "AQUARIUM_")
		}
		return true
	})
	return found
}

// TestContextRefRawAccessIsConfined is U-16b: the raw ref bytes leave the
// formatting-safe types only where refs are persisted or projected.
func TestContextRefRawAccessIsConfined(t *testing.T) {
	allowed := map[string]bool{
		"internal/app/publication/serialization.go":                  true,
		"internal/app/publication/model.go":                          true,
		"internal/app/publication/live_composite.go":                 true,
		"internal/adapters/filesystem/diagnosticstore.go":            true,
		"internal/adapters/filesystem/coordination_intent_darwin.go": true,
		"internal/adapters/haepari/client_darwin.go":                 true,
		"internal/entrypoint/mulgae/observation_documents.go":        true,
	}
	for path, file := range productionGoFiles(t) {
		if strings.HasPrefix(path, "internal/domain/") || allowed[path] {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok && (selector.Sel.Name == "RawValue" || selector.Sel.Name == "RawValues") {
				t.Errorf("%s: raw context ref access through %s", path, selector.Sel.Name)
			}
			return true
		})
	}
}

// TestLiveCompositeRefsNeverNil guards the legacy builder behind a nil refs
// argument of PrepareLiveComposite: every production call passes its refs as
// an address expression, which is never nil, and no production code takes the
// function as a value. The probe shows the check rejects each other form.
func TestLiveCompositeRefsNeverNil(t *testing.T) {
	probe, err := parser.ParseFile(token.NewFileSet(), "probe.go", `package probe

func use(refs *int, prepare func(int, *int) int) {
	publication.PrepareLiveComposite(1, nil)
	publication.PrepareLiveComposite(1, refs)
	prepare = publication.PrepareLiveComposite
	publication.PrepareLiveComposite(1, &request.ContextRefs)
}
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	if calls, violations := liveCompositeRefsViolations(map[string]*ast.File{"probe.go": probe}); calls != 3 || len(violations) != 3 {
		t.Fatalf("probe: %d calls, violations %q; want 3 and 3", calls, violations)
	}
	calls, violations := liveCompositeRefsViolations(productionGoFiles(t))
	if calls == 0 {
		t.Fatal("found no production call of PrepareLiveComposite")
	}
	for _, violation := range violations {
		t.Error(violation)
	}
}

// liveCompositeRefsViolations counts the calls of PrepareLiveComposite in
// files and lists each reference that is not a call whose last (refs)
// argument is an address expression.
func liveCompositeRefsViolations(files map[string]*ast.File) (int, []string) {
	const name = "PrepareLiveComposite"
	calls, violations := 0, []string{}
	for path, file := range files {
		declared := map[*ast.Ident]bool{}
		selected := map[*ast.Ident]ast.Expr{}
		called := map[ast.Expr]*ast.CallExpr{}
		var references []*ast.Ident
		ast.Inspect(file, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.FuncDecl:
				declared[value.Name] = true
			case *ast.SelectorExpr:
				selected[value.Sel] = value
			case *ast.CallExpr:
				called[value.Fun] = value
			case *ast.Ident:
				if value.Name == name {
					references = append(references, value)
				}
			}
			return true
		})
		for _, reference := range references {
			if declared[reference] {
				continue
			}
			var owner ast.Expr = reference
			if selector, ok := selected[reference]; ok {
				owner = selector
			}
			call, ok := called[owner]
			if !ok {
				violations = append(violations, path+": "+name+" is used as a value")
				continue
			}
			calls++
			if len(call.Args) == 0 {
				violations = append(violations, path+": "+name+" is called without refs")
				continue
			}
			if address, ok := call.Args[len(call.Args)-1].(*ast.UnaryExpr); !ok || address.Op != token.AND {
				violations = append(violations, path+": "+name+" refs is not an address expression")
			}
		}
	}
	return calls, violations
}
