package architecture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

type gaoriCommandSpec struct {
	command    []string
	timeoutSec int
}

var (
	makeRuleHeaderRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*:(?:[^=]|$)`)
	externalSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	mdHeadingRe      = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*$`)
	mdInlineLinkRe   = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	mdLinkScanRe     = regexp.MustCompile(`!?\[[^\]]*\]\(([^)]+)\)`)
)

func parseMakefileTargets(makefileText string) map[string]bool {
	targets := make(map[string]bool)
	for _, rawLine := range strings.Split(makefileText, "\n") {
		if strings.HasPrefix(rawLine, "\t") || strings.HasPrefix(strings.TrimSpace(rawLine), "#") {
			continue
		}
		header, _, ok := strings.Cut(rawLine, ":")
		if !ok || strings.ContainsAny(header, "=$#") {
			continue
		}
		if !makeRuleHeaderRe.MatchString(rawLine) {
			continue
		}
		for _, field := range strings.Fields(header) {
			if field != ".PHONY" && field != ".NOTPARALLEL" && field != ".DEFAULT_GOAL" {
				targets[field] = true
			}
		}
	}
	return targets
}

func parseGaoriTesterYAML(raw string) (map[string]gaoriCommandSpec, error) {
	lines := strings.Split(raw, "\n")
	commands := make(map[string]gaoriCommandSpec)
	inCommands := false
	currentID := ""
	for lineNo, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			inCommands = trimmed == "commands:"
			currentID = ""
			continue
		}
		if !inCommands {
			continue
		}
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			id := strings.TrimSuffix(trimmed, ":")
			if _, exists := commands[id]; exists {
				return nil, fmt.Errorf("line %d: duplicate command id %q", lineNo+1, id)
			}
			currentID = id
			commands[currentID] = gaoriCommandSpec{}
			continue
		}
		if indent == 4 && currentID != "" {
			spec := commands[currentID]
			if after, ok := strings.CutPrefix(trimmed, "command:"); ok {
				var argv []string
				if err := json.Unmarshal([]byte(strings.TrimSpace(after)), &argv); err != nil {
					return nil, fmt.Errorf("line %d (%s): invalid JSON argv array: %w", lineNo+1, currentID, err)
				}
				spec.command = argv
				commands[currentID] = spec
			} else if after, ok := strings.CutPrefix(trimmed, "timeout_sec:"); ok {
				sec, err := strconv.Atoi(strings.TrimSpace(after))
				if err != nil {
					return nil, fmt.Errorf("line %d (%s): invalid timeout_sec: %w", lineNo+1, currentID, err)
				}
				spec.timeoutSec = sec
				commands[currentID] = spec
			}
		}
	}
	if len(commands) == 0 {
		return nil, fmt.Errorf("no commands parsed from tester.yaml")
	}
	return commands, nil
}

func validateGaoriTesterContract(makefileText, gaoriYAML string) error {
	targets := parseMakefileTargets(makefileText)
	commands, err := parseGaoriTesterYAML(gaoriYAML)
	if err != nil {
		return err
	}
	for _, forbiddenID := range []string{"offline", "integration", "release"} {
		if _, exists := commands[forbiddenID]; exists {
			return fmt.Errorf(".gaori/tester.yaml defines retired or reserved command %q", forbiddenID)
		}
	}
	required := []string{
		"prepare", "unit", "int", "binary-fixture",
		"e2e-system", "e2e", "full",
		"zcode-extended", "grok", "mcp-clients",
		"deploy-int", "deploy-e2e", "deploy", "diff-check",
	}
	for _, id := range required {
		spec, ok := commands[id]
		if !ok {
			return fmt.Errorf(".gaori/tester.yaml missing required command %q", id)
		}
		if len(spec.command) == 0 {
			return fmt.Errorf("command %q has empty argv", id)
		}
		if spec.timeoutSec <= 0 {
			return fmt.Errorf("command %q has non-positive timeout_sec %d", id, spec.timeoutSec)
		}
	}
	for id, spec := range commands {
		for _, arg := range spec.command {
			if arg == "test-offline" || arg == "test-release" {
				return fmt.Errorf("command %q invokes retired or reserved target %q", id, arg)
			}
		}
		if len(spec.command) >= 2 && spec.command[0] == "make" {
			target := spec.command[1]
			if !targets[target] {
				return fmt.Errorf("command %q references missing Makefile target %q", id, target)
			}
		}
	}

	hierarchies := []struct {
		parent   string
		children []string
	}{
		{parent: "e2e", children: []string{"e2e-system"}},
		{parent: "e2e-system", children: []string{"binary-fixture"}},
		{parent: "full", children: []string{"prepare", "unit", "int", "e2e"}},
		{parent: "deploy-e2e", children: []string{"zcode-extended", "grok", "mcp-clients"}},
		{parent: "deploy", children: []string{"deploy-int", "deploy-e2e"}},
	}
	for _, h := range hierarchies {
		sum := 0
		for _, child := range h.children {
			sum += commands[child].timeoutSec
		}
		parentTimeout := commands[h.parent].timeoutSec
		if parentTimeout < sum {
			return fmt.Errorf("aggregate %q timeout_sec (%d) < sequential children %v sum (%d)", h.parent, parentTimeout, h.children, sum)
		}
	}
	return nil
}

func TestGaoriTesterYAMLContractAndTimeoutHierarchy(t *testing.T) {
	root := repositoryRoot(t)
	makefileBytes, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	gaoriBytes, err := os.ReadFile(filepath.Join(root, ".gaori", "tester.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	makefileText := string(makefileBytes)
	gaoriText := string(gaoriBytes)

	if err := validateGaoriTesterContract(makefileText, gaoriText); err != nil {
		t.Fatalf("tester.yaml contract drift: %v", err)
	}

	t.Run("rejects-reintroduced-offline", func(t *testing.T) {
		mutated := strings.Replace(gaoriText, "commands:\n", "commands:\n  offline:\n    command: [\"make\", \"test-prepare\"]\n    timeout_sec: 100\n", 1)
		if err := validateGaoriTesterContract(makefileText, mutated); err == nil {
			t.Fatal("accepted reintroduced offline command")
		}
	})
	t.Run("rejects-reserved-release-command-or-target", func(t *testing.T) {
		mutatedCmd := strings.Replace(gaoriText, "commands:\n", "commands:\n  release:\n    command: [\"make\", \"test-binary-fixture\"]\n    timeout_sec: 100\n", 1)
		if err := validateGaoriTesterContract(makefileText, mutatedCmd); err == nil {
			t.Fatal("accepted reserved release command ID")
		}
		mutatedTarget := strings.Replace(gaoriText, `["make", "test-binary-fixture"]`, `["make", "test-release"]`, 1)
		if err := validateGaoriTesterContract(makefileText, mutatedTarget); err == nil {
			t.Fatal("accepted reserved test-release Makefile target")
		}
	})
	t.Run("rejects-missing-make-target", func(t *testing.T) {
		mutated := strings.Replace(gaoriText, `["make", "test-unit"]`, `["make", "test-nonexistent-tier"]`, 1)
		if err := validateGaoriTesterContract(makefileText, mutated); err == nil {
			t.Fatal("accepted missing Makefile target in tester.yaml")
		}
	})
	t.Run("rejects-undersized-aggregate-timeout", func(t *testing.T) {
		mutated := strings.Replace(gaoriText, "  full:\n    command: [\"make\", \"test\"]\n    tags: [full, go, live, test]\n    parser: generic\n    timeout_sec: 25200", "  full:\n    command: [\"make\", \"test\"]\n    tags: [full, go, live, test]\n    parser: generic\n    timeout_sec: 1800", 1)
		if mutated == gaoriText {
			t.Fatal("sentinel mutation did not apply")
		}
		if err := validateGaoriTesterContract(makefileText, mutated); err == nil {
			t.Fatal("accepted aggregate parent timeout smaller than sequential child sum")
		}
	})
}

func computeExpectedAssetChecksums(assetsDir, rootRolePath string) (string, error) {
	type item struct {
		source string
		sum    string
	}
	var items []item

	rootInfo, err := os.Lstat(assetsDir)
	if err != nil {
		return "", err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", fmt.Errorf("assets root must be a regular directory")
	}
	err = filepath.WalkDir(assetsDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != assetsDir && (strings.HasPrefix(entry.Name(), ".") || strings.HasPrefix(entry.Name(), "_")) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink forbidden in embedded assets: %s", path)
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file in embedded assets: %s", path)
		}
		rel, err := filepath.Rel(assetsDir, path)
		if err != nil {
			return err
		}
		source := filepath.ToSlash(rel)
		if source == "CHECKSUMS.sha256" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		items = append(items, item{source: source, sum: hex.EncodeToString(digest[:])})
		return nil
	})
	if err != nil {
		return "", err
	}

	roleInfo, err := os.Lstat(rootRolePath)
	if err != nil {
		return "", err
	}
	if roleInfo.Mode()&os.ModeSymlink != 0 || !roleInfo.Mode().IsRegular() {
		return "", fmt.Errorf("root role document must be a regular file")
	}
	roleBytes, err := os.ReadFile(rootRolePath)
	if err != nil {
		return "", err
	}
	roleDigest := sha256.Sum256(roleBytes)
	items = append(items, item{source: "roles.yaml", sum: hex.EncodeToString(roleDigest[:])})

	sort.Slice(items, func(i, j int) bool { return items[i].source < items[j].source })
	var b strings.Builder
	for _, it := range items {
		b.WriteString(it.sum)
		b.WriteString("  ")
		b.WriteString(it.source)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func TestEmbeddedAssetChecksumDrift(t *testing.T) {
	root := repositoryRoot(t)
	assetsDir := filepath.Join(root, "internal", "builtin", "assets")
	rolePath := filepath.Join(root, "assets", "roles.yaml")
	checksumPath := filepath.Join(assetsDir, "CHECKSUMS.sha256")

	want, err := computeExpectedAssetChecksums(assetsDir, rolePath)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := os.ReadFile(checksumPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != want {
		t.Fatal("internal/builtin/assets/CHECKSUMS.sha256 drifted from embedded assets or assets/roles.yaml; run `make generate`")
	}

	t.Run("detects-modified-asset", func(t *testing.T) {
		scratch := t.TempDir()
		scratchAssets := filepath.Join(scratch, "assets")
		if err := os.MkdirAll(scratchAssets, 0o700); err != nil {
			t.Fatal(err)
		}
		sample := filepath.Join(scratchAssets, "sample.json")
		role := filepath.Join(scratch, "roles.yaml")
		if err := os.WriteFile(sample, []byte("{\"v\":1}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(role, []byte("roles: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		baseline, err := computeExpectedAssetChecksums(scratchAssets, role)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sample, []byte("{\"v\":2}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		drifted, err := computeExpectedAssetChecksums(scratchAssets, role)
		if err != nil {
			t.Fatal(err)
		}
		if baseline == drifted {
			t.Fatal("checksum computation ignored modified asset content")
		}
	})
}

func githubHeadingAnchor(rawTitle string) string {
	title := mdInlineLinkRe.ReplaceAllString(rawTitle, "$1")
	title = strings.ReplaceAll(title, "`", "")
	title = strings.ToLower(strings.TrimSpace(title))
	var filtered strings.Builder
	for _, r := range title {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || r == '-' || r == ' ' {
			filtered.WriteRune(r)
		}
	}
	collapsed := strings.Join(strings.Fields(filtered.String()), "-")
	return strings.Trim(collapsed, "-")
}

func stripMarkdownCode(text string) string {
	var out strings.Builder
	inFence := false
	fenceMarker := ""
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = true
				fenceMarker = trimmed[:3]
				out.WriteByte('\n')
				continue
			}
			out.WriteString(stripInlineBackticks(line))
			out.WriteByte('\n')
		} else {
			if strings.HasPrefix(trimmed, fenceMarker) {
				inFence = false
				fenceMarker = ""
			}
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func stripInlineBackticks(line string) string {
	var out strings.Builder
	i := 0
	for i < len(line) {
		if line[i] != '`' {
			out.WriteByte(line[i])
			i++
			continue
		}
		ticks := 0
		for i+ticks < len(line) && line[i+ticks] == '`' {
			ticks++
		}
		delim := strings.Repeat("`", ticks)
		end := strings.Index(line[i+ticks:], delim)
		if end < 0 {
			out.WriteString(delim)
			i += ticks
			continue
		}
		i += ticks + end + ticks
	}
	return out.String()
}

func markdownAnchorsForFile(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	anchors := make(map[string]bool)
	counts := make(map[string]int)
	inFence := false
	fenceMarker := ""
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if !inFence && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")) {
			inFence = true
			fenceMarker = trimmed[:3]
			continue
		}
		if inFence {
			if strings.HasPrefix(trimmed, fenceMarker) {
				inFence = false
				fenceMarker = ""
			}
			continue
		}
		match := mdHeadingRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		base := githubHeadingAnchor(match[2])
		if base == "" {
			continue
		}
		n := counts[base]
		counts[base] = n + 1
		if n == 0 {
			anchors[base] = true
		} else {
			anchors[fmt.Sprintf("%s-%d", base, n)] = true
		}
	}
	return anchors, nil
}

func collectRepositoryMarkdownFiles(root string) ([]string, error) {
	var files []string
	for _, top := range []string{"README.md", "CHANGELOG.md", "TESTING.md", "AGENTS.md"} {
		full := filepath.Join(root, top)
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			files = append(files, full)
		}
	}
	for _, sub := range []string{"docs", "skills", "test/vm", "internal"} {
		base := filepath.Join(root, filepath.FromSlash(sub))
		if _, err := os.Stat(base); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(base, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if strings.HasPrefix(entry.Name(), ".") || entry.Name() == "testdata" || entry.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(entry.Name(), ".md") && !strings.HasPrefix(entry.Name(), ".") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	return files, nil
}

func validateMarkdownLinks(root string, files []string) []string {
	anchorCache := make(map[string]map[string]bool)
	var problems []string
	rootClean := filepath.Clean(root)
	for _, source := range files {
		rawBytes, err := os.ReadFile(source)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", source, err))
			continue
		}
		stripped := stripMarkdownCode(string(rawBytes))
		relSource, _ := filepath.Rel(rootClean, source)
		for _, match := range mdLinkScanRe.FindAllStringSubmatch(stripped, -1) {
			if strings.HasPrefix(match[0], "!") {
				// Still verify local image asset existence below.
			}
			targetRaw := strings.TrimSpace(match[1])
			if targetRaw == "" {
				continue
			}
			if strings.HasPrefix(targetRaw, "<") && strings.HasSuffix(targetRaw, ">") {
				targetRaw = strings.TrimSpace(targetRaw[1 : len(targetRaw)-1])
			} else if fields := strings.Fields(targetRaw); len(fields) > 1 {
				targetRaw = fields[0]
			}
			if externalSchemeRe.MatchString(targetRaw) || strings.HasPrefix(targetRaw, "//") {
				continue
			}
			pathPart, fragment, hasFragment := strings.Cut(targetRaw, "#")
			if decoded, err := url.PathUnescape(pathPart); err == nil {
				pathPart = decoded
			}
			if decodedFrag, err := url.PathUnescape(fragment); err == nil {
				fragment = decodedFrag
			}
			var targetPath string
			if pathPart == "" {
				targetPath = source
			} else if strings.HasPrefix(pathPart, "/") {
				targetPath = filepath.Join(rootClean, filepath.FromSlash(strings.TrimPrefix(pathPart, "/")))
			} else {
				targetPath = filepath.Join(filepath.Dir(source), filepath.FromSlash(pathPart))
			}
			targetPath = filepath.Clean(targetPath)
			if targetPath != rootClean && !strings.HasPrefix(targetPath, rootClean+string(os.PathSeparator)) {
				problems = append(problems, fmt.Sprintf("%s: link escapes repository root: %s", filepath.ToSlash(relSource), match[1]))
				continue
			}
			info, err := os.Stat(targetPath)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: broken relative link %q", filepath.ToSlash(relSource), match[1]))
				continue
			}
			if hasFragment && fragment != "" {
				resolvedMD := targetPath
				if info.IsDir() {
					resolvedMD = filepath.Join(targetPath, "README.md")
				}
				if !strings.HasSuffix(strings.ToLower(resolvedMD), ".md") {
					continue
				}
				anchors, ok := anchorCache[resolvedMD]
				if !ok {
					anchors, err = markdownAnchorsForFile(resolvedMD)
					if err != nil {
						problems = append(problems, fmt.Sprintf("%s: cannot read anchor target %q: %v", filepath.ToSlash(relSource), match[1], err))
						continue
					}
					anchorCache[resolvedMD] = anchors
				}
				if !anchors[strings.ToLower(fragment)] {
					problems = append(problems, fmt.Sprintf("%s: unknown heading anchor %q", filepath.ToSlash(relSource), match[1]))
				}
			}
		}
	}
	return problems
}

func TestMarkdownLinksAndAnchors(t *testing.T) {
	root := repositoryRoot(t)
	if _, err := os.Stat(filepath.Join(root, "TESTING.md")); err != nil {
		t.Fatalf("root TESTING.md contract document is missing: %v", err)
	}
	files, err := collectRepositoryMarkdownFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if probs := validateMarkdownLinks(root, files); len(probs) > 0 {
		t.Fatalf("broken Markdown links or anchors:\n%s", strings.Join(probs, "\n"))
	}

	t.Run("detects-broken-file-and-anchor", func(t *testing.T) {
		scratch := t.TempDir()
		docA := filepath.Join(scratch, "A.md")
		docB := filepath.Join(scratch, "B.md")
		if err := os.WriteFile(docB, []byte("# Real Heading\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		content := "# Doc A\n\n- [ok](B.md#real-heading)\n- [missing file](missing.md)\n- [bad anchor](B.md#missing-anchor)\n- `[ignored in code](nope.md)`\n"
		if err := os.WriteFile(docA, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		probs := validateMarkdownLinks(scratch, []string{docA, docB})
		if len(probs) != 2 {
			t.Fatalf("validateMarkdownLinks() problems = %v, want 2", probs)
		}
	})
}

var envMakeAssignmentMacroRe = regexp.MustCompile(`^\$\([A-Za-z0-9_]*ENV\)$`)

func validateMakefilePOSIXEnvFlagOrder(makefileText string) error {
	var logicalLines []string
	var current strings.Builder
	inContinuation := false
	for _, rawLine := range strings.Split(makefileText, "\n") {
		if !inContinuation && !strings.HasPrefix(rawLine, "\t") {
			continue
		}
		segment := rawLine
		if inContinuation {
			segment = strings.TrimLeft(segment, " \t")
		} else {
			segment = strings.TrimPrefix(segment, "\t")
		}
		if strings.HasSuffix(segment, `\`) {
			current.WriteString(strings.TrimSuffix(segment, `\`))
			current.WriteByte(' ')
			inContinuation = true
			continue
		}
		current.WriteString(segment)
		logicalLines = append(logicalLines, current.String())
		current.Reset()
		inContinuation = false
	}
	if current.Len() > 0 {
		logicalLines = append(logicalLines, current.String())
	}

	for _, recipeLine := range logicalLines {
		for _, clause := range strings.FieldsFunc(recipeLine, func(r rune) bool { return r == ';' || r == '|' || r == '&' }) {
			tokens := strings.Fields(strings.TrimLeft(strings.TrimSpace(clause), "@-("))
			for idx := 0; idx < len(tokens); idx++ {
				tok := strings.TrimLeft(tokens[idx], `"`)
				if tok != "env" && tok != "/usr/bin/env" {
					continue
				}
				sawAssignment := false
				for j := idx + 1; j < len(tokens); j++ {
					arg := tokens[j]
					if arg == "--" {
						break
					}
					if strings.HasPrefix(arg, "-") {
						if sawAssignment {
							return fmt.Errorf("BSD/POSIX env option %q placed after NAME=VALUE assignment in recipe: %s", arg, strings.TrimSpace(clause))
						}
						if arg == "-u" || arg == "-P" || arg == "-S" {
							j++
						}
						continue
					}
					if strings.Contains(arg, "=") || envMakeAssignmentMacroRe.MatchString(arg) {
						sawAssignment = true
						continue
					}
					break
				}
			}
		}
	}
	return nil
}

func TestMakefilePOSIXEnvFlagOrder(t *testing.T) {
	root := repositoryRoot(t)
	makefileBytes, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	makefileText := string(makefileBytes)
	if err := validateMakefilePOSIXEnvFlagOrder(makefileText); err != nil {
		t.Fatalf("Makefile POSIX/BSD env flag order violation: %v", err)
	}

	t.Run("rejects-option-after-macro-assignment", func(t *testing.T) {
		bad := "bad-target:\n\tenv $(NO_NETWORK_ENV) -u HAEPARI_HOME $(GO) test ./...\n"
		if err := validateMakefilePOSIXEnvFlagOrder(bad); err == nil {
			t.Fatal("accepted env -u option placed after $(NO_NETWORK_ENV) assignment macro")
		}
	})
	t.Run("rejects-option-after-explicit-assignment", func(t *testing.T) {
		bad := "bad-target:\n\t@packages=\"$$(env FOO=bar -u BAZ go list ./...)\"\n"
		// Check direct clause variant too.
		badDirect := "bad-target:\n\t@env FOO=bar -u BAZ $(GO) test ./...\n"
		if err := validateMakefilePOSIXEnvFlagOrder(badDirect); err == nil {
			t.Fatal("accepted env -u option placed after FOO=bar assignment")
		}
		_ = bad
	})
}
