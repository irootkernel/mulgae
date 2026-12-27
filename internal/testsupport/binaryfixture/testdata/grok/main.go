// The offline Grok fixture implements the plain version probe and staged
// qualification, review and extraction output used by the terminal adapter.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const fakeUnpackedRuntimeHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var qualificationMode = "success"
var reviewMode = "success"
var unpackMode = "success"

var inputPaths = regexp.MustCompile(`at (/\S+) (?:using|from).*? to (/\S+)`)
var noncePattern = regexp.MustCompile(`(?m)^MULGAE_COMPLETE:[0-9a-f]+$`)

type fixtureConfig struct {
	QualificationMode string `json:"qualification_mode"`
	ReviewMode        string `json:"review_mode"`
	UnpackMode        string `json:"unpack_mode,omitempty"`
}

func applyFixtureConfig() {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	raw, err := os.ReadFile(exe + ".fixture.json")
	if errors.Is(err, os.ErrNotExist) {
		if resolved, evalErr := filepath.EvalSymlinks(exe); evalErr == nil && resolved != exe {
			raw, err = os.ReadFile(resolved + ".fixture.json")
		}
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return
	}
	if err != nil {
		panic(err)
	}
	var loaded fixtureConfig
	if err := json.Unmarshal(raw, &loaded); err != nil {
		panic(err)
	}
	if loaded.QualificationMode != "" {
		qualificationMode = loaded.QualificationMode
	}
	if loaded.ReviewMode != "" {
		reviewMode = loaded.ReviewMode
	}
	if loaded.UnpackMode != "" {
		unpackMode = loaded.UnpackMode
	}
}

func handleAgentHostUnpackProbe() {
	rtDir := os.Getenv("GROK_AGENT_HOST_RUNTIME_DIR")
	if rtDir == "" {
		os.Exit(2)
	}
	countPath := filepath.Join(rtDir, ".unpack-count")
	count := 0
	if raw, err := os.ReadFile(countPath); err == nil {
		if parsed, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil && parsed >= 0 {
			count = parsed
		}
	}
	if err := os.WriteFile(countPath, []byte(strconv.Itoa(count+1)+"\n"), 0o600); err != nil {
		panic(err)
	}
	switch unpackMode {
	case "fail":
		os.Exit(1)
	case "corrupt":
		hashDir := filepath.Join(rtDir, fakeUnpackedRuntimeHash)
		nodeBinDir := filepath.Join(hashDir, "node", "bin")
		if err := os.MkdirAll(nodeBinDir, 0o700); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(hashDir, ".unpacked"), []byte("ok\n"), 0o600); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(nodeBinDir, "node"), []byte("not-executable\n"), 0o600); err != nil {
			panic(err)
		}
		os.Exit(2)
	default:
		hashDir := filepath.Join(rtDir, fakeUnpackedRuntimeHash)
		nodeBinDir := filepath.Join(hashDir, "node", "bin")
		if err := os.MkdirAll(nodeBinDir, 0o700); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(hashDir, ".unpacked"), []byte("ok\n"), 0o600); err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(nodeBinDir, "node"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			panic(err)
		}
		os.Exit(2)
	}
}

func main() {
	applyFixtureConfig()
	if len(os.Args) >= 3 && os.Args[1] == "agent-host" && os.Args[2] == "run" {
		handleAgentHostUnpackProbe()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		switch qualificationMode {
		case "version":
			fmt.Println("grok 1.0.116 (abcdef123456) [stable]")
			return
		case "login":
			fmt.Fprintln(os.Stderr, "auth.login_required")
			os.Exit(1)
		case "unavailable":
			fmt.Fprintln(os.Stderr, "service unavailable")
			os.Exit(1)
		case "wait-for-adapter-timer":
			for {
				time.Sleep(time.Second)
			}
		}
		fmt.Println("grok 2.0.25 (abcdef123456, public 1.0.116) [unified]")
		return
	}
	// The review command can exceed the PTY's canonical input limit when it
	// repeats long fixture paths. Grok reads the input from a raw terminal.
	fd := int(os.Stdin.Fd())
	term, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		panic(err)
	}
	term.Lflag &^= unix.ICANON | unix.ECHO
	term.Cc[unix.VMIN], term.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, term); err != nil {
		panic(err)
	}
	fmt.Println("MULGAE_FIXTURE_IDLE")
	input := bufio.NewReader(os.Stdin)
	line, err := input.ReadString('\n')
	if err != nil {
		panic(err)
	}
	paths := inputPaths.FindStringSubmatch(line)
	if len(paths) != 3 {
		panic("fixture terminal launch did not supply prompt and output paths")
	}
	prompt, err := os.ReadFile(paths[1])
	if err != nil {
		panic(err)
	}
	fmt.Println("MULGAE_FIXTURE_WORKING")
	qualification := strings.HasSuffix(paths[2], "/probe.json")
	mode := reviewMode
	if qualification {
		mode = qualificationMode
	}
	if mode == "wait-for-adapter-timer" {
		// Remain in native working status until the adapter's own timer fires.
		_, _ = input.ReadString('\n')
		return
	}
	if mode == "quota-unsafe-mode" {
		if err := os.WriteFile(paths[2], []byte("fixture provider output"), 0600); err != nil {
			panic(err)
		}
		if err := os.Chmod(paths[2], 0666); err != nil {
			panic(err)
		}
		mode = "quota"
	}
	if mode == "quota-cleanup" {
		if err := os.Mkdir(filepath.Join(filepath.Dir(paths[2]), "unexpected-directory"), 0700); err != nil {
			panic(err)
		}
		mode = "quota"
	}
	if reportRejection(mode) {
		_, _ = input.ReadString('\n')
		return
	}
	const reviewJSON = `{"schema_version":"mulgae-provider-review-output.v1","summary":"Fixture","completeness":"complete","findings":[],"limitations":[]}`
	output := "# Grok fixture review\n\n```json\n" + reviewJSON + "\n```"
	if qualification {
		fields := make(map[string]string)
		for _, line := range strings.Split(string(prompt), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok && (key == "root" || key == "link" || key == "role") {
				fields[key] = value
			}
		}
		if len(fields) != 3 {
			panic("missing qualification challenge")
		}
		proof := struct {
			Root string `json:"root"`
			Link string `json:"link"`
			Role string `json:"role"`
		}{fields["root"], fields["link"], fields["role"]}
		body, err := json.Marshal(proof)
		if err != nil {
			panic(err)
		}
		output = string(body)
	} else {
		if strings.HasSuffix(paths[2], "/extraction.json") {
			output = reviewJSON
		}
		nonce := noncePattern.Find(prompt)
		if len(nonce) == 0 {
			panic("review or extraction expected a completion nonce")
		}
		output += "\n" + string(nonce)
	}
	if err := os.WriteFile(paths[2], []byte(output+"\n"), 0600); err != nil {
		panic(err)
	}
	fmt.Println("MULGAE_FIXTURE_DONE")
	_, _ = input.ReadString('\n')
}

func reportRejection(mode string) bool {
	switch mode {
	case "login":
		fmt.Println("auth.login_required")
		fmt.Println("MULGAE_FIXTURE_ERROR")
	case "unavailable":
		fmt.Println("service unavailable")
		fmt.Println("MULGAE_FIXTURE_ERROR")
	case "quota":
		fmt.Println("MULGAE_FIXTURE_BLOCKED_QUOTA")
	case "rate_limit":
		fmt.Println("MULGAE_FIXTURE_BLOCKED_RATE_LIMIT")
	case "timeout":
		fmt.Println("timeout waiting for response")
		fmt.Println("MULGAE_FIXTURE_ERROR")
	default:
		return false
	}
	return true
}
