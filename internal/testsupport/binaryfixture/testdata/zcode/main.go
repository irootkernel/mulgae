// The offline integration fixture implements the herdr-zcode companion CLI
// operations needed by Mulgae and reads its per-fixture parameters from
// <executable>.fixture.json.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type fixtureConfig struct {
	BarrierDirectory string `json:"barrier_directory"`
	AppBundle        string `json:"app_bundle"`
	Mode             string `json:"mode"`
	Journal          bool   `json:"journal"`
	ObserverSocket   string `json:"observer_socket"`
	ReportBody       string `json:"report_body"`
}

type observation struct {
	Argv                   []string `json:"argv"`
	CWD                    string   `json:"cwd"`
	Prompt                 string   `json:"prompt"`
	Destination            string   `json:"destination,omitempty"`
	ToolAllowlist          []string `json:"tool_allowlist"`
	Purpose                string   `json:"purpose,omitempty"`
	Namespace              string   `json:"namespace,omitempty"`
	AquariumContextPresent bool     `json:"aquarium_context_present"`
}

var (
	cfg       fixtureConfig
	roleGuide = regexp.MustCompile("Mulgae ROOT REVIEW ROLE GUIDE/[0-9]+: ([A-Z]+)")
)

func loadFixtureConfig() fixtureConfig {
	exe, err := os.Executable()
	must(err)
	raw, err := os.ReadFile(exe + ".fixture.json")
	if errors.Is(err, os.ErrNotExist) {
		if resolved, evalErr := filepath.EvalSymlinks(exe); evalErr == nil && resolved != exe {
			raw, err = os.ReadFile(resolved + ".fixture.json")
		}
	}
	must(err)
	var loaded fixtureConfig
	must(json.Unmarshal(raw, &loaded))
	return loaded
}

func main() {
	cfg = loadFixtureConfig()
	argv := os.Args[1:]
	if len(argv) == 0 {
		panic("missing companion command")
	}
	switch argv[0] {
	case "--version":
		observeHost("version", "")
		fmt.Println(`{"name":"herdr-zcode","version":"0.2.0","runtimes":["core"],"osc7501":true,"capabilities":["core","osc7501","catalogFile","prepareIsolated","checkDesktop"]}`)
		return
	case "--check-desktop":
		observeHost("check-desktop", "")
		if value(argv, "--app-bundle") != cfg.AppBundle {
			panic("wrong fake app bundle")
		}
		if cfg.Mode == "app-version" {
			emit(map[string]any{"compatible": false, "reason": "app_version_below_minimum", "appVersion": "3.18.1", "appBundle": cfg.AppBundle, "minZcodeAppVersion": "3.18.2"})
			os.Exit(1)
		}
		emit(map[string]any{"compatible": true, "appVersion": "4.0.0", "appBundle": cfg.AppBundle, "minZcodeAppVersion": "3.18.2"})
		return
	case "prepare-isolated":
		if value(argv, "--app-bundle") != cfg.AppBundle {
			panic("wrong preparation app bundle")
		}
		dir := value(argv, "--out-dir")
		namespace := filepath.Base(filepath.Dir(filepath.Dir(dir)))
		observeHost("prepare-isolated", namespace)
		if cfg.Mode == "probe-login-account" || cfg.Mode == "exec-login-account" && strings.HasPrefix(namespace, "provider-zcode-security-") {
			fmt.Println(`{"reason":"desktop_account_unavailable","message":"fixture"}`)
			os.Exit(1)
		}
		if cfg.Mode == "probe-login-keychain" || cfg.Mode == "exec-login-keychain" && strings.HasPrefix(namespace, "provider-zcode-security-") {
			fmt.Println(`{"reason":"desktop_keychain_unavailable","message":"fixture"}`)
			os.Exit(1)
		}
		if cfg.Mode == "offline-unavailable" {
			fmt.Println(`{"reason":"preparation_interrupted","message":"fixture"}`)
			os.Exit(1)
		}
		if cfg.Mode == "offline-security" {
			fmt.Println(`{"reason":"catalog_invalid","message":"fixture"}`)
			os.Exit(1)
		}
		auth, catalog := filepath.Join(dir, "auth.json"), filepath.Join(dir, "catalog.json")
		account := "fixture-account"
		contents := []byte(`{"revision":30}`)
		accountBytes := []byte(`{"providerId":"account:zai-individual-coding-plan","identity":"fixture-account","accountAccess":{"type":"zhipu-account","mode":"individual-coding-plan","accountType":"zai"}}`)
		must(os.WriteFile(auth, accountBytes, 0o600))
		must(os.WriteFile(catalog, contents, 0o400))
		emit(map[string]any{
			"authFile": auth, "catalogFile": catalog, "catalogRevision": 30,
			"catalogSHA256": fmt.Sprintf("%x", sha256.Sum256(contents)), "catalogSource": "bundled",
			"appVersion": "4.0.0", "minZcodeAppVersion": "3.18.2", "providerId": "account:zai-individual-coding-plan",
			"accountIdentitySHA256": fmt.Sprintf("%x", sha256.Sum256([]byte(account))),
		})
		return
	case "--runtime":
	default:
		panic("non-canonical companion command")
	}
	if value(argv, "--runtime") != "core" || value(argv, "--mode") != "yolo" || value(argv, "--interaction-policy") != "block" ||
		value(argv, "--app-bundle") != cfg.AppBundle || value(argv, "--catalog-file") == "" {
		panic("non-canonical companion pane arguments")
	}
	auth := value(argv, "--auth-file")
	namespace := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(auth))))
	if cfg.Journal {
		observe(observation{Purpose: "pane-start", Namespace: namespace}, false)
	}
	must(os.Remove(auth))
	fmt.Println("MULGAE_FIXTURE_IDLE")
	input, err := bufio.NewReader(os.Stdin).ReadString('\n')
	must(err)
	promptPath := regexp.MustCompile(`at (.+?) through EOF`).FindStringSubmatch(input)
	destination := regexp.MustCompile(`write the required output to (.+?)\.(?: JSON-only| In the same Write call,|\r?\n)`).FindStringSubmatch(input)
	if len(promptPath) != 2 || len(destination) != 2 {
		panic("unexpected terminal input")
	}
	body, err := os.ReadFile(promptPath[1])
	must(err)
	prompt := string(body)
	nonce := regexp.MustCompile(`(?m)^MULGAE_COMPLETE:[0-9a-f]+$`).FindString(prompt)
	if nonce == "" {
		panic("missing completion binding")
	}
	cwd, err := os.Getwd()
	must(err)
	allow := strings.Split(value(argv, "--tool-allowlist"), ",")
	observed := observation{Argv: argv, CWD: cwd, Prompt: prompt, Destination: destination[1], ToolAllowlist: allow}
	_, observed.AquariumContextPresent = os.LookupEnv("AQUARIUM_CONTEXT")
	if cfg.Journal {
		observed.Namespace = namespace
		switch {
		case strings.Contains(prompt, "Prove readiness by returning exactly one JSON object and nothing else."):
			observed.Purpose = "qualification"
		case strings.Contains(prompt, "Mulgae admitted extraction target metadata"):
			observed.Purpose = "extraction"
		case strings.Contains(prompt, "Mulgae ROOT REVIEW REPAIR PLAN/1"):
			observed.Purpose = "repair"
		case roleGuide.MatchString(prompt):
			observed.Purpose = "initial-review"
		default:
			panic("unclassified fixture prompt")
		}
	}
	observe(observed, false)
	fmt.Println("MULGAE_FIXTURE_WORKING")
	var output string
	switch {
	case strings.Contains(prompt, "Prove readiness by returning exactly one JSON object and nothing else."):
		switch cfg.Mode {
		case "probe-login-blocked", "probe-login-blocked-drain":
			block("AUTH")
			return
		case "probe-refusal-wrong-nonce":
			must(os.WriteFile(destination[1], []byte(capabilityProof(prompt)+"\nMULGAE_COMPLETE:wrong-invocation\n"), 0o600))
			block("QUOTA")
			return
		case "probe-quota":
			block("QUOTA")
			return
		case "probe-rate_limit":
			block("RATE_LIMIT")
			return
		case "probe-permission":
			block("PERMISSION")
			return
		case "probe-unavailable", "probe-timeout":
			if cfg.Mode == "probe-unavailable" {
				fmt.Println("service unavailable")
			} else {
				fmt.Println("timeout waiting for response")
			}
			fmt.Println("MULGAE_FIXTURE_ERROR")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			return
		}
		output = capabilityProof(prompt)
		if cfg.Mode == "probe-wrong-nonce" {
			nonce = "MULGAE_COMPLETE:wrong-invocation"
		}
	case strings.Contains(prompt, "Mulgae admitted extraction target metadata"):
		output = extraction(prompt)
	default:
		role := roleGuide.FindStringSubmatch(prompt)
		if len(role) == 2 {
			switch {
			case cfg.Mode == "exec-login-all" || role[1] == "SECURITY" && (cfg.Mode == "exec-login-blocked" || cfg.Mode == "exec-login-mixed" || cfg.Mode == "resume-partial-repair"):
				block("AUTH")
				return
			case cfg.Mode == "exec-rate_limit":
				block("RATE_LIMIT")
				return
			case cfg.Mode == "exec-quota":
				block("QUOTA")
				return
			case cfg.Mode == "resume-mixed-parent" && (role[1] == "SECURITY" || role[1] == "TESTING"),
				role[1] == "SECURITY" && (cfg.Mode == "resume-mixed-unavailable" || cfg.Mode == "resume-mixed-accepted" || cfg.Mode == "resume-login-barrier"):
				if cfg.Mode == "resume-login-barrier" {
					waitForPeer()
				}
				block("AUTH")
				return
			case cfg.Mode == "resume-execution-unavailable", cfg.Mode == "resume-mixed-unavailable" && role[1] == "TESTING":
				fmt.Println("service unavailable")
				fmt.Println("MULGAE_FIXTURE_ERROR")
				_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
				return
			case role[1] == "LOGIC" && cfg.Mode == "exec-login-mixed":
				block("QUOTA")
				return
			}
		}
		if !reviewFailureVariant() {
			waitForPeer()
			output = report(prompt)
		}
	}
	must(os.WriteFile(destination[1], []byte(strings.TrimSpace(output)+"\n"+nonce+"\n"), 0o600))
	fmt.Println("MULGAE_FIXTURE_DONE")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func block(kind string) {
	fmt.Println("MULGAE_FIXTURE_BLOCKED_" + kind)
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func emit(value any) { must(json.NewEncoder(os.Stdout).Encode(value)) }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func value(args []string, name string) string {
	for index, arg := range args[:len(args)-1] {
		if arg == name {
			return args[index+1]
		}
	}
	return ""
}

func extraction(prompt string) string {
	start, end := strings.Index(prompt, "```json"), strings.LastIndex(prompt, "```")
	if start >= 0 && end > start {
		return strings.TrimSpace(prompt[start+len("```json") : end])
	}
	return "{}"
}

// capabilityProof extracts the controlled qualification binding from the
// packet and returns the JSON object a real provider would answer with.
func capabilityProof(prompt string) string {
	root := regexp.MustCompile(`(?:root must be |root=)([0-9a-f]{64})`).FindStringSubmatch(prompt)
	link := regexp.MustCompile(`(?:link must be |link=)([^\s;]+)`).FindStringSubmatch(prompt)
	role := regexp.MustCompile(`(?:role must be |role=)([a-z]+)`).FindStringSubmatch(prompt)
	if len(root) != 2 || len(link) != 2 || len(role) != 2 {
		panic("native qualification reference did not resolve")
	}
	return fmt.Sprintf(`{"root":%q,"link":%q,"role":%q}`, root[1], link[1], role[1])
}

// reviewFailureVariant simulates a terminal provider failure or cancellation wait.
func reviewFailureVariant() bool {
	switch cfg.Mode {
	case "wait_review":
		if cfg.BarrierDirectory != "" {
			observe(observation{}, true)
		}
		for {
			time.Sleep(time.Second)
		}
	case "rate_limit_review":
		fmt.Fprintln(os.Stderr, "rate_limit")
		os.Exit(1)
	case "login_review":
		fmt.Fprintln(os.Stderr, "zcode login required")
		os.Exit(1)
	case "fail_review":
		fmt.Fprintln(os.Stderr, "provider execution failed")
		os.Exit(1)
	}
	return false
}

func observe(value observation, barrier bool) {
	wire, err := json.Marshal(map[string]any{
		"observation": value, "barrier": barrier, "pid": os.Getpid(),
	})
	must(err)
	fmt.Println("MULGAE_FIXTURE_OBSERVE " + string(wire))
	reply, err := bufio.NewReader(os.Stdin).ReadString('\n')
	must(err)
	if strings.TrimSpace(reply) != "acknowledged" {
		panic("fixture observation failed")
	}
}

func observeHost(purpose, namespace string) {
	if !cfg.Journal {
		return
	}
	connection, err := net.DialTimeout("unix", cfg.ObserverSocket, time.Second)
	must(err)
	defer connection.Close()
	must(connection.SetDeadline(time.Now().Add(2 * time.Second)))
	must(json.NewEncoder(connection).Encode(map[string]observation{
		"observation": {Purpose: purpose, Namespace: namespace},
	}))
	var acknowledged bool
	must(json.NewDecoder(connection).Decode(&acknowledged))
	if !acknowledged {
		panic("fixture host observation refused")
	}
}

func waitForPeer() {
	if cfg.BarrierDirectory != "" {
		observe(observation{}, true)
	}
}

// report returns the complete assistant message for the requested role.
func report(prompt string) string {
	role := roleGuide.FindStringSubmatch(prompt)
	if len(role) != 2 {
		panic("ZCode review prompt omits the role guide")
	}
	if cfg.Mode == "resume-partial-repair" && role[1] == "TESTING" {
		if strings.Contains(prompt, "Mulgae ROOT REVIEW REPAIR PLAN/1") {
			return `{"schema_version":"mulgae-provider-review-output.v1","summary":"Testing report.","completeness":"complete","limitations":[],"findings":[]}`
		}
		fence := strings.Repeat(string(rune(96)), 3)
		return fence + "json\n{\"findings\":\n" + fence
	}
	if cfg.Mode == "fail_security_review" && role[1] == "SECURITY" {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(cfg.BarrierDirectory + "/fail-security"); err == nil {
				fmt.Fprintln(os.Stderr, "provider execution failed")
				os.Exit(1)
			}
			time.Sleep(10 * time.Millisecond)
		}
		panic("controlled security failure was not released")
	}
	return strings.ReplaceAll(cfg.ReportBody, "__ROLE__", strings.ToLower(role[1]))
}
