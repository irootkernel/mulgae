//go:build darwin && arm64

package providercli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	grokTerminalStartupTimeout  = 45 * time.Second
	grokTerminalCheckInInterval = 15 * time.Second
	grokTerminalColumns         = 160
	grokTerminalRows            = 48

	grokToolsWorkspaceReview = "read_file,grep,list_dir,Write"
	grokToolsGitReview       = "read_file,grep,list_dir,Write,Bash"
	grokToolsPromptBound     = "read_file,Write"
)

// grokMinimalDisposableRequirementsTOML is written inside disposable GROK_HOME
// (<namespace>/home/.grok/requirements.toml) before each Grok launch. It
// disables external hooks, MCP servers, rules, sessions, skills, plugins, and
// managed configs without embedding any native-home path or sandbox.toml file.
const grokMinimalDisposableRequirementsTOML = `fail_closed = true
allow_managed_mcp_servers_only = true
enable_all_project_mcp_servers = false
allowed_mcp_servers = []
plugin_auto_update = false

[compat.claude]
agents = false
hooks = false
mcps = false
rules = false
sessions = false
skills = false

[compat.codex]
hooks = false
sessions = false
skills = false

[compat.cursor]
agents = false
hooks = false
mcps = false
rules = false
sessions = false
skills = false

[features]
campaigns = false
codebase_indexing = false
managed_config = false
mcp_auto_restart = false
mcp_liveness_watchers = false
mcp_recursive_config_watch = false

[paths]
extra_rule_dirs = []
extra_skill_dirs = []

[plugins]
enabled = []
paths = []
`

type grokTerminalProfile struct{}

var _ terminalHostPreparer = grokTerminalProfile{}

func (grokTerminalProfile) Family() string { return FamilyGrok }

func (grokTerminalProfile) RequireOSCReporting() bool { return true }

func (grokTerminalProfile) RequireCompletionNonce(purpose terminalInvocationPurpose) bool {
	return purpose == terminalPurposeReview || purpose == terminalPurposeExtraction
}

func (grokTerminalProfile) OutputFilename(purpose terminalInvocationPurpose) string {
	switch purpose {
	case terminalPurposeExtraction:
		return stagedExtractionOutputFilename
	case terminalPurposeQualification:
		return stagedProbeOutputFilename
	default:
		return stagedOutputFilename
	}
}

func (grokTerminalProfile) StartupTimeout(terminalInvocationPurpose) time.Duration {
	return grokTerminalStartupTimeout
}

func (grokTerminalProfile) CheckInInterval(terminalInvocationPurpose) time.Duration {
	return grokTerminalCheckInInterval
}

func (grokTerminalProfile) TerminalSize() (int, int) {
	return grokTerminalColumns, grokTerminalRows
}

func (grokTerminalProfile) PrepareDisposableHomes(inv terminalProfileInvocation) ([]ports.EnvironmentVariable, error) {
	if !validCanonicalAbsolute(inv.HomeDir) || inv.HomeDir == string(filepath.Separator) {
		return nil, fmt.Errorf("grok terminal: invalid disposable home")
	}
	homeFile, err := openAbsoluteDirectory(inv.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("grok terminal: open disposable home: %w", err)
	}
	defer func() { _ = homeFile.Close() }()

	if err := unix.Mkdirat(int(homeFile.Fd()), ".grok", 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("grok terminal: create disposable .grok: %w", err)
	}
	grokDir, err := openDirectoryAt(homeFile, ".grok")
	if err != nil {
		return nil, fmt.Errorf("grok terminal: open disposable .grok: %w", err)
	}
	defer func() { _ = grokDir.Close() }()

	var stat unix.Stat_t
	if err := unix.Fstat(int(grokDir.Fd()), &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		stat.Uid != uint32(unix.Geteuid()) || stat.Mode&0o077 != 0 {
		return nil, fmt.Errorf("grok terminal: unsafe disposable .grok directory")
	}

	if err := writeDisposableGrokRequirementsTOML(grokDir); err != nil {
		return nil, err
	}

	grokHome := filepath.Join(inv.HomeDir, ".grok")
	pairs := [][2]string{
		{"GROK_HOME", grokHome},
		{"PATH", "/usr/bin:/bin"},
		{"TERM", "xterm-256color"},
		{"COLORTERM", "truecolor"},
		{"TERM_PROGRAM", "ghostty"},
		{"LANG", "en_US.UTF-8"},
	}
	if inv.GrokAgentHostSocket != "" {
		pairs = append(pairs, [2]string{"GROK_AGENT_HOST_SOCKET", inv.GrokAgentHostSocket})
	}
	if inv.GrokAgentHostRuntimeDir != "" {
		pairs = append(pairs, [2]string{"GROK_AGENT_HOST_RUNTIME_DIR", inv.GrokAgentHostRuntimeDir})
	}
	env := make([]ports.EnvironmentVariable, 0, len(pairs))
	for _, pair := range pairs {
		v, err := ports.NewEnvironmentVariable(pair[0], pair[1])
		if err != nil {
			return nil, fmt.Errorf("grok terminal: env %s: %w", pair[0], err)
		}
		env = append(env, v)
	}
	return env, nil
}

func writeDisposableGrokRequirementsTOML(grokDir *os.File) error {
	var token [12]byte
	if _, err := rand.Read(token[:]); err != nil {
		return fmt.Errorf("grok terminal: generate requirements temp token: %w", err)
	}
	tmpName := ".requirements-" + hex.EncodeToString(token[:]) + ".toml"
	dirFD := int(grokDir.Fd())
	fd, err := unix.Openat(dirFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("grok terminal: create requirements.toml candidate: %w", err)
	}
	tmpFile := os.NewFile(uintptr(fd), "grok-requirements-candidate")
	payload := []byte(grokMinimalDisposableRequirementsTOML)
	n, writeErr := tmpFile.Write(payload)
	syncErr := tmpFile.Sync()
	closeErr := tmpFile.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil || n != len(payload) {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		return fmt.Errorf("grok terminal: write requirements.toml: %w", err)
	}
	// Reject an attacker-planted symlink or non-regular file at requirements.toml.
	var existing unix.Stat_t
	if err := unix.Fstatat(dirFD, "requirements.toml", &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if existing.Mode&unix.S_IFMT != unix.S_IFREG || existing.Uid != uint32(unix.Geteuid()) {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
			return fmt.Errorf("grok terminal: unsafe existing requirements.toml")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		return fmt.Errorf("grok terminal: inspect requirements.toml: %w", err)
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, "requirements.toml"); err != nil {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		return fmt.Errorf("grok terminal: install requirements.toml: %w", err)
	}
	return nil
}

func grokReviewNeedsBashGate(scope domain.LiveSourceScope) bool {
	switch scope {
	case domain.LiveSourceStage, domain.LiveSourceHead, domain.LiveSourceCommit, domain.LiveSourceDiff:
		return true
	default:
		return false
	}
}

func grokTerminalTools(purpose terminalInvocationPurpose, liveScope domain.LiveSourceScope, hasLiveScope bool) string {
	switch purpose {
	case terminalPurposeReview:
		if hasLiveScope && grokReviewNeedsBashGate(liveScope) {
			return grokToolsGitReview
		}
		return grokToolsWorkspaceReview
	default:
		return grokToolsPromptBound
	}
}

func grokTerminalBaseArgv(definition RuntimeDefinition, purpose terminalInvocationPurpose, liveScope domain.LiveSourceScope, hasLiveScope bool) ([]string, error) {
	if !validCanonicalAbsolute(definition.Executable()) {
		return nil, fmt.Errorf("grok terminal: invalid executable")
	}
	if !validGrokSettings(definition.GrokModel(), definition.GrokReasoningEffort()) {
		return nil, errInvalidGrokSettings
	}
	argv := []string{
		definition.Executable(),
		"--no-auto-update",
		"--no-leader",
		"--disable-web-search",
		"--no-subagents",
		"--no-plan",
		"--no-memory",
		"--deny", "MCPTool",
		"--permission-mode", "bypassPermissions",
		// Trust ONLY Mulgae's verified read-only neutral --cwd inside disposable
		// GROK_HOME so ~/.mulgae/home/AGENTS.md does not trigger Grok's
		// interactive folder-trust blocked(permission) startup prompt.
		"--trust",
		"--no-alt-screen",
		"--tools", grokTerminalTools(purpose, liveScope, hasLiveScope),
	}
	if model := definition.GrokModel(); model != "" {
		argv = append(argv, "-m", model)
	}
	if effort := definition.GrokReasoningEffort(); effort != "" {
		argv = append(argv, "--reasoning-effort", effort)
	}
	return argv, nil
}

func grokBindTerminalCWD(argv []string, neutralCWD string) ([]string, error) {
	if len(argv) == 0 || !validCanonicalAbsolute(neutralCWD) || neutralCWD == string(filepath.Separator) {
		return nil, fmt.Errorf("grok terminal: invalid neutral working directory")
	}
	return append(append([]string(nil), argv...), "--cwd", neutralCWD), nil
}

func (grokTerminalProfile) BuildArgv(inv terminalProfileInvocation) ([]string, error) {
	base, err := grokTerminalBaseArgv(inv.Definition, inv.Purpose, inv.LiveScope, inv.HasLiveScope)
	if err != nil {
		return nil, err
	}
	return grokBindTerminalCWD(base, inv.NeutralCWD.String())
}

func (grokTerminalProfile) BuildInitialInput(inv terminalProfileInvocation) string {
	switch inv.Purpose {
	case terminalPurposeReview:
		return fmt.Sprintf(
			"Read the ENTIRE review prompt file at %s from line 1 to the very last line using read_file (if read_file truncates output, continue calling read_file with line offsets until EOF). "+
				"IMPORTANT DELIVERY OVERRIDE: Regardless of any instruction inside %s mentioning returning a final response message, "+
				"write your complete Markdown review report to %s using the Write tool, ending with the exact %s verification line from the end of %s.",
			inv.PromptPath, inv.PromptPath, inv.OutputPath, terminalCompletionNoncePrefix, inv.PromptPath,
		)
	case terminalPurposeExtraction:
		return fmt.Sprintf(
			"Read the ENTIRE extraction prompt file at %s from line 1 to the very last line using read_file (if read_file truncates output, continue calling read_file with line offsets until EOF). "+
				"IMPORTANT DELIVERY OVERRIDE: Regardless of any instruction inside %s mentioning returning a final response message, "+
				"write your extraction output (the requested JSON object, or a brief plain-text refusal if refusing transcription) to %s using the Write tool, followed on the final non-empty line by the exact %s verification line from the end of %s.",
			inv.PromptPath, inv.PromptPath, inv.OutputPath, terminalCompletionNoncePrefix, inv.PromptPath,
		)
	default:
		return fmt.Sprintf(
			"Read the ENTIRE prompt file at %s using read_file and write ONLY the exact requested JSON object to %s using the Write tool before finishing.",
			inv.PromptPath, inv.OutputPath,
		)
	}
}

func (grokTerminalProfile) BuildPromptTrailer(inv terminalProfileInvocation) []byte {
	switch inv.Purpose {
	case terminalPurposeReview:
		return []byte(fmt.Sprintf(
			"\n\n---\nMULGAE TERMINAL DELIVERY CONTRACT:\n"+
				"1. Write your complete Markdown review report to %s using the Write tool.\n"+
				"2. Make the final non-empty line of %s EXACTLY the line below (verbatim, on its own line, with no surrounding fences or punctuation):\n"+
				"%s%s\n",
			inv.OutputPath, inv.OutputPath, terminalCompletionNoncePrefix, inv.CompletionNonce,
		))
	case terminalPurposeExtraction:
		return []byte(fmt.Sprintf(
			"\n\n---\nMULGAE TERMINAL DELIVERY CONTRACT:\n"+
				"1. Write your extraction output (the requested JSON object, or a brief plain-text refusal if refusing transcription) to %s using the Write tool.\n"+
				"2. After the end of your extraction output, add a newline and make the final non-empty line of %s EXACTLY the line below (verbatim, on its own line, with no surrounding fences or punctuation):\n"+
				"%s%s\n",
			inv.OutputPath, inv.OutputPath, terminalCompletionNoncePrefix, inv.CompletionNonce,
		))
	default:
		return []byte(fmt.Sprintf(
			"\n\n---\nMULGAE TERMINAL DELIVERY CONTRACT:\n"+
				"Write ONLY the exact requested single JSON object (no Markdown fences, no narration, no extra text) to %s using the Write tool.\n",
			inv.OutputPath,
		))
	}
}

const (
	grokMaxSocketPathBytes   = 100
	grokUnpackCommandTimeout = 20 * time.Second
	grokMinMachOSizeBytes    = 1 << 20
)

func (grokTerminalProfile) PrepareHost(ctx context.Context, inv *terminalProfileInvocation) (terminalHostPreparation, error) {
	if ctx == nil || inv == nil || !inv.NativeHome.Valid() || !inv.SourceRoot.Valid() {
		return terminalHostPreparation{}, providerRuntimeFailure(
			domain.DiagnosticCauseProviderSpawnFailed,
			fmt.Errorf("grok terminal: invalid host preparation invocation"),
		)
	}
	grokParentPath := grokRuntimeTempParent()
	grokParentRoot, err := ports.NewAnchoredRoot(grokParentPath)
	if err != nil {
		return terminalHostPreparation{}, providerRuntimeFailure(
			domain.DiagnosticCauseWorkspaceRevalidationFailed,
			fmt.Errorf("grok terminal: invalid runtime temp parent: %w", err),
		)
	}

	var (
		runtimeTemp ports.AnchoredRoot
		socketOwner *namespaceLease
		rtOwner     *namespaceLease
	)
	cleanupOwners := func() error {
		return errors.Join(
			cleanupShortRuntimeDir(rtOwner, "Grok unpacked runtime"),
			cleanupShortRuntimeDir(socketOwner, "Grok runtime temp"),
		)
	}

	if inv.Namespace != nil {
		lease := inv.Namespace
		lease.terminalMu.Lock()
		if lease.cleanupStage != namespaceCleanupInitial || lease.drained {
			lease.terminalMu.Unlock()
			return terminalHostPreparation{}, providerRuntimeFailure(
				domain.DiagnosticCauseWorkspaceRevalidationFailed,
				fmt.Errorf("grok terminal: namespace is closing"),
			)
		}
		runtimeTemp, err = lease.ensureGrokRuntimeTemp()
		if err != nil {
			lease.terminalMu.Unlock()
			return terminalHostPreparation{}, providerRuntimeFailure(
				domain.DiagnosticCauseWorkspaceRevalidationFailed,
				fmt.Errorf("grok terminal: allocate runtime temp: %w", err),
			)
		}
		rtDir, unpackErr := lease.ensureGrokUnpackedRuntime(ctx, inv.Definition.Executable(), inv.NativeHome, inv.SourceRoot)
		lease.terminalMu.Unlock()
		if unpackErr != nil {
			return terminalHostPreparation{}, providerRuntimeFailure(
				domain.DiagnosticCauseProviderSpawnFailed,
				unpackErr,
			)
		}
		inv.GrokAgentHostRuntimeDir = rtDir
	} else {
		childName, hexErr := terminalRandomHex(8)
		if hexErr != nil {
			return terminalHostPreparation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, hexErr)
		}
		socketOwner, runtimeTemp, err = allocateShortRuntimeDir(grokParentPath, childName, "Grok runtime temp")
		if err != nil {
			_ = cleanupShortRuntimeDir(socketOwner, "Grok runtime temp")
			return terminalHostPreparation{}, providerRuntimeFailure(
				domain.DiagnosticCauseWorkspaceRevalidationFailed,
				fmt.Errorf("grok terminal: allocate standalone runtime temp: %w", err),
			)
		}
		rtDir, owner, unpackErr := prepareGrokUnpackedRuntimeDir(ctx, inv.Definition.Executable(), inv.NativeHome, inv.SourceRoot)
		if unpackErr != nil {
			_ = cleanupShortRuntimeDir(owner, "Grok unpacked runtime")
			_ = cleanupShortRuntimeDir(socketOwner, "Grok runtime temp")
			return terminalHostPreparation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, unpackErr)
		}
		rtOwner = owner
		inv.GrokAgentHostRuntimeDir = rtDir
	}

	sockToken, err := terminalRandomHex(4)
	if err != nil {
		_ = cleanupOwners()
		return terminalHostPreparation{}, providerRuntimeFailure(domain.DiagnosticCauseProviderSpawnFailed, err)
	}
	socketPath := filepath.Join(runtimeTemp.String(), "s-"+sockToken+".sock")
	if len(socketPath) >= grokMaxSocketPathBytes {
		_ = cleanupOwners()
		return terminalHostPreparation{}, providerRuntimeFailure(
			domain.DiagnosticCauseWorkspaceRevalidationFailed,
			fmt.Errorf("grok terminal: agent-host socket path exceeds bound (%d bytes)", len(socketPath)),
		)
	}
	inv.GrokAgentHostSocket = socketPath

	var cpRoots []ports.AnchoredRoot
	if inv.Namespace != nil && inv.Namespace.managedParent.Valid() {
		zcodeAlias, aliasErr := ports.NewAnchoredRoot(zcodeRuntimeTempDirectory)
		if aliasErr != nil {
			_ = cleanupOwners()
			return terminalHostPreparation{}, providerRuntimeFailure(domain.DiagnosticCauseWorkspaceRevalidationFailed, aliasErr)
		}
		cpRoots = append(cpRoots, zcodeAlias)
	}

	var cleanupFn func() error
	if socketOwner != nil || rtOwner != nil {
		cleanupFn = cleanupOwners
	}
	return terminalHostPreparation{
		runtimeTemp:              runtimeTemp,
		managedRuntimeTempParent: grokParentRoot,
		controlPlaneRoots:        cpRoots,
		postTeardown:             func() error { return drainGrokAgentHostDaemon(socketPath) },
		cleanup:                  cleanupFn,
	}, nil
}

type grokDaemonProc struct {
	pid          int
	pgrp         int
	isSupervisor bool
}

const (
	grokDaemonPollInterval   = 50 * time.Millisecond
	grokDaemonGraceDuration  = 300 * time.Millisecond
	grokDaemonTermDuration   = 1 * time.Second
	grokDaemonKillDuration   = 3500 * time.Millisecond
	grokDaemonMaxParsedArgc  = 4096
	grokDaemonSupervisorName = "grok-agent-host-supervisor"
)

// parseDarwinProcArgsArgv extracts ONLY argv[0..argc-1] from Darwin
// kern.procargs2 bytes, deliberately stopping before envp so inherited
// environment variables never widen daemon matching.
func parseDarwinProcArgsArgv(raw []byte) []string {
	if len(raw) < 4 {
		return nil
	}
	argc := int(binary.LittleEndian.Uint32(raw[:4]))
	if argc <= 0 || argc > grokDaemonMaxParsedArgc {
		return nil
	}
	idx := 4
	execEnd := bytes.IndexByte(raw[idx:], 0)
	if execEnd < 0 {
		return nil
	}
	idx += execEnd + 1
	for idx < len(raw) && raw[idx] == 0 {
		idx++
	}
	argv := make([]string, 0, min(argc, 32))
	for i := 0; i < argc && idx < len(raw); i++ {
		argEnd := bytes.IndexByte(raw[idx:], 0)
		if argEnd < 0 {
			break
		}
		argv = append(argv, string(raw[idx:idx+argEnd]))
		idx += argEnd + 1
	}
	return argv
}

// isGrokAgentHostDaemonArgv matches only the exact per-invocation Grok 2.x
// detached agent-host supervisor or node daemon bound to socketPath via argv.
func isGrokAgentHostDaemonArgv(argv []string, socketPath string) (isSupervisor bool, matched bool) {
	if socketPath == "" || len(argv) == 0 {
		return false, false
	}
	hasSupervisor := false
	hasSocket := false
	hasListen := false
	hasUnixSocket := false
	listenTarget := "unix://" + socketPath
	for _, arg := range argv {
		switch arg {
		case grokDaemonSupervisorName:
			hasSupervisor = true
		case socketPath:
			hasSocket = true
		case "--listen":
			hasListen = true
		case listenTarget:
			hasUnixSocket = true
		}
	}
	if hasSupervisor && hasSocket {
		return true, true
	}
	if hasListen && hasUnixSocket {
		return false, true
	}
	return false, false
}

func findGrokAgentHostDaemonProcs(socketPath string) ([]grokDaemonProc, error) {
	if socketPath == "" {
		return nil, nil
	}
	euid := unix.Geteuid()
	selfPID := os.Getpid()
	selfPgrp := unix.Getpgrp()
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", euid)
	if err != nil {
		return nil, fmt.Errorf("grok terminal: enumerate same-UID processes: %w", err)
	}
	var matches []grokDaemonProc
	for _, proc := range procs {
		pid := int(proc.Proc.P_pid)
		pgrp := int(proc.Eproc.Pgid)
		if pid <= 1 || pid == selfPID || pgrp == selfPgrp {
			continue
		}
		raw, err := unix.SysctlRaw("kern.procargs2", pid)
		if err != nil {
			continue
		}
		argv := parseDarwinProcArgsArgv(raw)
		if isSup, ok := isGrokAgentHostDaemonArgv(argv, socketPath); ok {
			matches = append(matches, grokDaemonProc{pid: pid, pgrp: pgrp, isSupervisor: isSup})
		}
	}
	return matches, nil
}

func signalGrokDaemonProcs(procs []grokDaemonProc, sig syscall.Signal) {
	selfPID := os.Getpid()
	selfPgrp := unix.Getpgrp()
	for _, p := range procs {
		if p.isSupervisor && p.pgrp == p.pid && p.pgrp > 1 && p.pgrp != selfPgrp {
			if err := syscall.Kill(-p.pgrp, sig); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EPERM) {
				_ = err
			}
		}
		if p.pid > 1 && p.pid != selfPID && p.pgrp != selfPgrp {
			if err := syscall.Kill(p.pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EPERM) {
				_ = err
			}
		}
	}
}

func waitGrokDaemonAbsent(socketPath string, duration time.Duration) ([]grokDaemonProc, error) {
	deadline := time.Now().Add(duration)
	for {
		remaining, err := findGrokAgentHostDaemonProcs(socketPath)
		if err != nil {
			return nil, err
		}
		if len(remaining) == 0 || !time.Now().Before(deadline) {
			return remaining, nil
		}
		time.Sleep(grokDaemonPollInterval)
	}
}

// drainGrokAgentHostDaemon waits briefly for Grok 2.x's detached agent-host
// supervisor/node daemon (matching this invocation's unique socketPath in argv
// only) to exit on stdin close, then escalates SIGTERM -> SIGKILL if needed.
func drainGrokAgentHostDaemon(socketPath string) error {
	if socketPath == "" {
		return nil
	}
	procs, err := findGrokAgentHostDaemonProcs(socketPath)
	if err != nil {
		return err
	}
	if len(procs) == 0 {
		return nil
	}
	procs, err = waitGrokDaemonAbsent(socketPath, grokDaemonGraceDuration)
	if err != nil {
		return err
	}
	if len(procs) == 0 {
		return nil
	}
	signalGrokDaemonProcs(procs, syscall.SIGTERM)
	procs, err = waitGrokDaemonAbsent(socketPath, grokDaemonTermDuration)
	if err != nil {
		return err
	}
	if len(procs) == 0 {
		return nil
	}
	signalGrokDaemonProcs(procs, syscall.SIGKILL)
	procs, err = waitGrokDaemonAbsent(socketPath, grokDaemonKillDuration)
	if err != nil {
		return err
	}
	if len(procs) != 0 {
		return fmt.Errorf("grok terminal: detached agent-host daemon survived teardown (%d remaining)", len(procs))
	}
	return nil
}

func isPrintableGrokSeatbeltPath(path string) bool {
	if !utf8.ValidString(path) || path == "" || path == "/" || !filepath.IsAbs(path) {
		return false
	}
	for _, r := range path {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func isGrokMachOBinary(path string) bool {
	ok, _, err := inspectGrokExecutableForUnpack(path)
	return err == nil && ok
}

// inspectGrokExecutableForUnpack inspects path without following symlinks and
// returns whether it is a regular Mach-O binary (>= 1 MiB) together with its
// exact FD-bound SHA-256 identity ("sha256:<64hex>"). Nonexistent paths,
// non-regular entries, files under 1 MiB, and non-Mach-O test stubs return
// (false, "", nil).
func inspectGrokExecutableForUnpack(path string) (bool, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("grok terminal: inspect executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() < grokMinMachOSizeBytes {
		return false, "", nil
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, "", fmt.Errorf("grok terminal: open executable for inspection: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || openedInfo.Size() < grokMinMachOSizeBytes || !os.SameFile(info, openedInfo) {
		return false, "", fmt.Errorf("grok terminal: executable identity drift during inspection")
	}
	var header [4]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return false, "", fmt.Errorf("grok terminal: read executable magic: %w", err)
	}
	magic := binary.LittleEndian.Uint32(header[:])
	switch magic {
	case 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca:
	default:
		return false, "", nil
	}
	hasher := sha256.New()
	_, _ = hasher.Write(header[:])
	if _, err := io.Copy(hasher, f); err != nil {
		return true, "", fmt.Errorf("grok terminal: hash executable: %w", err)
	}
	return true, "sha256:" + hex.EncodeToString(hasher.Sum(nil)), nil
}

func isLowerHex64(name string) bool {
	if len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// verifyUnpackedGrokRuntimeDir checks that rtDir contains exactly one 64-hex
// unpacked runtime directory (alongside optional regular lock/host dotfiles
// such as .host-* and .lock-*) with regular .unpacked marker and executable node/bin/node.
func verifyUnpackedGrokRuntimeDir(rtDir string) (bool, error) {
	dirFD, err := unix.Open(rtDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	dirFile := os.NewFile(uintptr(dirFD), rtDir)
	defer func() { _ = dirFile.Close() }()
	entries, err := dirFile.ReadDir(32)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	hashName := ""
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
				return false, nil
			}
			continue
		}
		if hashName != "" || !isLowerHex64(name) || !entry.IsDir() {
			return false, nil
		}
		hashName = name
	}
	if hashName == "" {
		return false, nil
	}
	hashFD, err := unix.Openat(dirFD, hashName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, nil
	}
	defer func() { _ = unix.Close(hashFD) }()

	unpackedFD, err := unix.Openat(hashFD, ".unpacked", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, nil
	}
	var unpackedStat unix.Stat_t
	unpackedErr := unix.Fstat(unpackedFD, &unpackedStat)
	_ = unix.Close(unpackedFD)
	if unpackedErr != nil || unpackedStat.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, nil
	}

	nodeDirFD, err := unix.Openat(hashFD, "node", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, nil
	}
	binDirFD, err := unix.Openat(nodeDirFD, "bin", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	_ = unix.Close(nodeDirFD)
	if err != nil {
		return false, nil
	}
	nodeFD, err := unix.Openat(binDirFD, "node", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	_ = unix.Close(binDirFD)
	if err != nil {
		return false, nil
	}
	var nodeStat unix.Stat_t
	nodeErr := unix.Fstat(nodeFD, &nodeStat)
	_ = unix.Close(nodeFD)
	if nodeErr != nil || nodeStat.Mode&unix.S_IFMT != unix.S_IFREG || nodeStat.Mode&0o111 == 0 {
		return false, nil
	}
	return true, nil
}

// ensureGrokUnpackedRuntime runs under lease.terminalMu during PrepareHost. It
// unpacks Grok 2.x's embedded agent-host runtime at most once per namespaceLease
// into /private/tmp/mulgae-grok-rt-<uid>/<16hex>/rt (read-only under Seatbelt
// across all Grok terminal purposes) and revalidates executable SHA-256,
// descriptor/directory identity, and unpacked runtime contents on every reuse.
// Non-Mach-O test stubs (!isGrokMachOBinary) return ("", nil); any Mach-O Grok
// unpack failure or validation drift fails closed with a typed error.
func (lease *namespaceLease) ensureGrokUnpackedRuntime(ctx context.Context, executable string, nativeHome, sourceRoot ports.AnchoredRoot) (string, error) {
	if lease == nil {
		return "", fmt.Errorf("grok terminal: nil namespace lease for unpacked runtime")
	}
	isMachO, execSHA256, err := inspectGrokExecutableForUnpack(executable)
	if err != nil {
		return "", err
	}
	if !isMachO {
		if lease.grokUnpackedRuntimeOwner != nil || lease.grokUnpackedRuntimeDir != "" || lease.grokUnpackedRuntimeExecSHA256 != "" {
			return "", fmt.Errorf("grok terminal: unpacked runtime executable identity drift")
		}
		return "", nil
	}
	if lease.grokUnpackedRuntimeOwner != nil {
		if lease.grokUnpackedRuntimeDir == "" || lease.grokUnpackedRuntimeExecSHA256 == "" {
			return "", fmt.Errorf("grok terminal: prior unpacked runtime cleanup pending drain")
		}
		if execSHA256 == "" || lease.grokUnpackedRuntimeExecSHA256 != execSHA256 {
			return "", fmt.Errorf("grok terminal: unpacked runtime executable SHA-256 drift")
		}
		stageRoot, err := lease.liveGrokUnpackedRuntimeStageRoot()
		if err != nil {
			return "", fmt.Errorf("grok terminal: unpacked runtime stage drift: %w", err)
		}
		expectedRtDir := filepath.Join(stageRoot.String(), "rt")
		if lease.grokUnpackedRuntimeDir != expectedRtDir {
			return "", fmt.Errorf("grok terminal: unpacked runtime directory path drift")
		}
		rtInfo, err := os.Lstat(expectedRtDir)
		if err != nil || !rtInfo.IsDir() || rtInfo.Mode()&os.ModeSymlink != 0 || rtInfo.Mode().Perm() != 0o700 {
			return "", fmt.Errorf("grok terminal: unpacked runtime directory identity drift")
		}
		if stat, ok := rtInfo.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(unix.Geteuid()) {
			return "", fmt.Errorf("grok terminal: unpacked runtime directory ownership drift")
		}
		valid, verifyErr := verifyUnpackedGrokRuntimeDir(expectedRtDir)
		if verifyErr != nil {
			return "", fmt.Errorf("grok terminal: revalidate unpacked runtime: %w", verifyErr)
		}
		if !valid {
			return "", fmt.Errorf("grok terminal: unpacked runtime contents drift")
		}
		return expectedRtDir, nil
	}
	stagePath := grokUnpackedRuntimePath(lease.generation)
	if stagePath == "" {
		return "", fmt.Errorf("grok terminal: invalid unpacked runtime generation")
	}
	rtDir, owner, err := unpackVerifiedGrokRuntimeStage(ctx, grokUnpackedRuntimeParent(), filepath.Base(stagePath), executable, nativeHome, sourceRoot)
	if err != nil {
		if owner != nil {
			if removeErr := owner.removeNamespaceRoot(); removeErr != nil {
				// Keep owner descriptors open on the lease so DrainTerminal can
				// retry descriptor-anchored removal instead of failing with
				// missing root descriptor.
				lease.grokUnpackedRuntimeOwner = owner
			} else if closeErr := owner.closeNamespaceDescriptors(); closeErr != nil {
				lease.grokUnpackedRuntimeOwner = owner
				lease.terminalErr = errors.Join(lease.terminalErr, fmt.Errorf("Grok unpacked runtime descriptor close: %w", closeErr))
			}
		}
		return "", err
	}
	lease.grokUnpackedRuntimeOwner = owner
	lease.grokUnpackedRuntimeDir = rtDir
	lease.grokUnpackedRuntimeExecSHA256 = execSHA256
	return rtDir, nil
}

// prepareGrokUnpackedRuntimeDir unpacks Grok 2.x's embedded agent-host runtime
// offline under a zero-network, zero-credential Seatbelt profile for standalone
// invocations without a namespaceLease. Non-Mach-O test stubs return
// ("", nil, nil); any Mach-O unpack or validation failure fails closed.
func prepareGrokUnpackedRuntimeDir(ctx context.Context, executable string, nativeHome, sourceRoot ports.AnchoredRoot) (string, *namespaceLease, error) {
	isMachO, _, err := inspectGrokExecutableForUnpack(executable)
	if err != nil {
		return "", nil, err
	}
	if !isMachO {
		return "", nil, nil
	}
	stageName, err := terminalRandomHex(8)
	if err != nil {
		return "", nil, err
	}
	return unpackVerifiedGrokRuntimeStage(ctx, grokUnpackedRuntimeParent(), stageName, executable, nativeHome, sourceRoot)
}

func unpackVerifiedGrokRuntimeStage(ctx context.Context, parentPath, stageName, executable string, nativeHome, sourceRoot ports.AnchoredRoot) (string, *namespaceLease, error) {
	grokCred := filepath.Join(nativeHome.String(), ".grok")
	if !isPrintableGrokSeatbeltPath(grokCred) || !isPrintableGrokSeatbeltPath(sourceRoot.String()) {
		return "", nil, fmt.Errorf("grok terminal: unrepresentable sandbox path for runtime unpack")
	}
	owner, stageRoot, err := allocateShortRuntimeDir(parentPath, stageName, "Grok unpacked runtime")
	if err != nil {
		return "", owner, fmt.Errorf("grok terminal: allocate unpacked runtime dir: %w", err)
	}
	stagePath := stageRoot.String()
	rtDir := filepath.Join(stagePath, "rt")
	homeDir := filepath.Join(stagePath, "home")
	grokHomeDir := filepath.Join(homeDir, ".grok")
	tmpDir := filepath.Join(stagePath, "tmp")
	for _, d := range []string{rtDir, homeDir, grokHomeDir, tmpDir} {
		if mkErr := os.Mkdir(d, 0o700); mkErr != nil {
			return "", owner, fmt.Errorf("grok terminal: create unpack subdir: %w", mkErr)
		}
	}
	profile := "(version 1)\n(allow default)\n(deny network*)\n" +
		"(deny file-write* file-link (require-all (require-not (subpath " + strconv.Quote(stagePath) + ")) (require-not (literal \"/dev/null\"))))\n" +
		"(deny file-read* file-write* file-link (subpath " + strconv.Quote(grokCred) + "))\n" +
		"(deny file-read* file-write* file-link (subpath " + strconv.Quote(sourceRoot.String()) + "))\n"

	unpackCtx, cancel := context.WithTimeout(ctx, grokUnpackCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(unpackCtx, "/usr/bin/sandbox-exec", "-p", profile, executable, "agent-host", "run", "--invalid-unpack-probe")
	cmd.Dir = tmpDir
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + homeDir,
		"GROK_HOME=" + grokHomeDir,
		"TMPDIR=" + tmpDir,
		"GROK_AGENT_HOST_RUNTIME_DIR=" + rtDir,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	runErr := cmd.Run()
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	_ = os.RemoveAll(homeDir)
	_ = os.RemoveAll(tmpDir)

	if err := ctx.Err(); err != nil {
		return "", owner, fmt.Errorf("grok terminal: unpack agent-host runtime interrupted: %w", err)
	}
	if errors.Is(unpackCtx.Err(), context.DeadlineExceeded) {
		return "", owner, fmt.Errorf("grok terminal: unpack agent-host runtime timed out after %s", grokUnpackCommandTimeout)
	}
	valid, verifyErr := verifyUnpackedGrokRuntimeDir(rtDir)
	if verifyErr != nil {
		return "", owner, fmt.Errorf("grok terminal: inspect unpacked runtime: %w", verifyErr)
	}
	if !valid {
		if runErr != nil {
			return "", owner, fmt.Errorf("grok terminal: unpack agent-host runtime failed validation (%w)", runErr)
		}
		return "", owner, fmt.Errorf("grok terminal: unpack agent-host runtime failed validation")
	}
	return rtDir, owner, nil
}

func (grokTerminalProfile) ConfigureBoundary(base ports.LiveReadOnlyBoundary, inv terminalProfileInvocation) (ports.LiveReadOnlyBoundary, error) {
	// Grok uses PaneTTY-only (never OwnedPTY).
	boundary, err := ports.NewLiveReadOnlyBoundaryWithPaneTTY(base, inv.NativeHome)
	if err != nil {
		return ports.LiveReadOnlyBoundary{}, err
	}
	if inv.Purpose == terminalPurposeReview && inv.HasLiveScope && grokReviewNeedsBashGate(inv.LiveScope) {
		allowed := ports.DefaultBashGateAllowedUnixSockets()
		if inv.GrokAgentHostSocket != "" {
			sockRoot, sockErr := ports.NewAnchoredRoot(inv.GrokAgentHostSocket)
			if sockErr != nil {
				return ports.LiveReadOnlyBoundary{}, fmt.Errorf("grok terminal: invalid agent-host socket allowlist path: %w", sockErr)
			}
			allowed = append(allowed, sockRoot)
		}
		boundary, err = ports.NewLiveReadOnlyBoundaryWithBashGate(boundary, allowed...)
		if err != nil {
			return ports.LiveReadOnlyBoundary{}, err
		}
	}
	return boundary, nil
}

// openNeutralQualificationDirectory opens or creates <nativeHome>/.mulgae/home
// descriptor-anchored with owner-only permissions and returns its open launch
// directory descriptor and canonical path without creating or mutating AGENTS.md.
func openNeutralQualificationDirectory(nativeHome string) (*os.File, ports.AnchoredRoot, error) {
	if !validCanonicalAbsolute(nativeHome) || nativeHome == string(filepath.Separator) {
		return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: invalid native home")
	}
	parent, err := openAbsoluteDirectory(nativeHome)
	if err != nil {
		return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: open native home: %w", err)
	}
	var dirs []*os.File
	dirs = append(dirs, parent)
	closeAll := func() {
		for i := len(dirs) - 1; i >= 0; i-- {
			_ = dirs[i].Close()
		}
	}
	euid := uint32(unix.Geteuid())
	var homeStat unix.Stat_t
	if err := unix.Fstat(int(parent.Fd()), &homeStat); err != nil || homeStat.Uid != euid || homeStat.Mode&0o022 != 0 {
		closeAll()
		return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: unsafe native home")
	}
	for _, component := range []string{".mulgae", "home"} {
		if err := unix.Mkdirat(int(parent.Fd()), component, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			closeAll()
			return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: create %s: %w", component, err)
		}
		next, err := openDirectoryAt(parent, component)
		if err != nil {
			closeAll()
			return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: open %s: %w", component, err)
		}
		dirs = append(dirs, next)
		var stat unix.Stat_t
		if err := unix.Fstat(int(next.Fd()), &stat); err != nil || stat.Uid != euid || stat.Mode&0o022 != 0 {
			closeAll()
			return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: unsafe %s permissions", component)
		}
		parent = next
	}
	canonicalPath, err := reviewerDescriptorPath(parent)
	if err != nil {
		closeAll()
		return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: resolve path: %w", err)
	}
	anchored, err := ports.NewAnchoredRoot(canonicalPath)
	if err != nil {
		closeAll()
		return nil, ports.AnchoredRoot{}, fmt.Errorf("neutral qualification directory: anchor path: %w", err)
	}
	// Close intermediate parents; return only the leaf descriptor.
	for i := len(dirs) - 2; i >= 0; i-- {
		_ = dirs[i].Close()
	}
	return parent, anchored, nil
}

// defaultControlPlanePathsForHome builds the shared control-plane roots and
// literal denials for nativeHome (DefaultControlPlaneRoots plus any inherited
// HC_SOCKET / HC_TERMINAL_SOCKET paths). Malformed, relative, unclean, or
// whitespace-padded socket variables fail closed, and symlinked ancestor
// prefixes are expanded missing-tolerantly so both raw and canonical paths are
// denied even when the socket leaf does not yet exist.
func defaultControlPlanePathsForHome(nativeHome ports.AnchoredRoot) ([]ports.AnchoredRoot, []ports.AnchoredRoot, error) {
	if !nativeHome.Valid() {
		return nil, nil, fmt.Errorf("control-plane paths: invalid native home")
	}
	uid := uint32(unix.Geteuid())
	roots, err := ports.DefaultControlPlaneRoots(nativeHome, uid)
	if err != nil {
		return nil, nil, err
	}
	var resolvedExtras []ports.AnchoredRoot
	for _, root := range roots {
		resolved, resolveErr := resolveControlPlanePathMissingTolerant(root.String())
		if resolveErr != nil {
			return nil, nil, fmt.Errorf("control-plane paths: default root (%q): %w", root.String(), resolveErr)
		}
		if resolved != root.String() {
			resolvedRoot, rootErr := ports.NewAnchoredRoot(resolved)
			if rootErr != nil {
				return nil, nil, fmt.Errorf("control-plane paths: resolved default root (%q -> %q): %w", root.String(), resolved, rootErr)
			}
			resolvedExtras = append(resolvedExtras, resolvedRoot)
		}
	}
	if len(resolvedExtras) > 0 {
		roots, err = ports.DefaultControlPlaneRoots(nativeHome, uid, resolvedExtras...)
		if err != nil {
			return nil, nil, fmt.Errorf("control-plane paths: validate resolved default roots: %w", err)
		}
	}
	var literals []ports.AnchoredRoot
	for _, envName := range []string{"HC_SOCKET", "HC_TERMINAL_SOCKET"} {
		raw := os.Getenv(envName)
		if raw == "" {
			continue
		}
		if strings.TrimSpace(raw) != raw || !filepath.IsAbs(raw) || filepath.Clean(raw) != raw {
			return nil, nil, fmt.Errorf("control-plane paths: %s (%q) must be a clean absolute path without surrounding whitespace", envName, raw)
		}
		rawRoots, rawLiterals, rawErr := ports.ControlPlanePathsForSocket(raw, nativeHome)
		if rawErr != nil {
			return nil, nil, fmt.Errorf("control-plane paths: %s (%q): %w", envName, raw, rawErr)
		}
		roots = append(roots, rawRoots...)
		literals = append(literals, rawLiterals...)
		resolved, resolveErr := resolveControlPlanePathMissingTolerant(raw)
		if resolveErr != nil {
			return nil, nil, fmt.Errorf("control-plane paths: %s (%q): %w", envName, raw, resolveErr)
		}
		if resolved != raw {
			resolvedRoots, resolvedLiterals, resolvedErr := ports.ControlPlanePathsForSocket(resolved, nativeHome)
			if resolvedErr != nil {
				return nil, nil, fmt.Errorf("control-plane paths: %s (%q -> %q): %w", envName, raw, resolved, resolvedErr)
			}
			roots = append(roots, resolvedRoots...)
			literals = append(literals, resolvedLiterals...)
		}
	}
	return deduplicateAnchoredRoots(roots), deduplicateAnchoredRoots(literals), nil
}

const (
	maxControlPlanePathComponents = 128
	maxControlPlaneSymlinkHops    = 40
)

func resolveControlPlanePathMissingTolerant(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path must be absolute")
	}
	current := "/"
	missingDepth := 0
	hops := 0
	queue := splitControlPlanePathComponents(path)
	if len(queue) > maxControlPlanePathComponents {
		return "", fmt.Errorf("resolved path exceeds component bound")
	}
	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if current != "/" {
				current = filepath.Dir(current)
				if missingDepth > 0 {
					missingDepth--
				}
			}
			continue
		}
		next := filepath.Join(current, seg)
		if missingDepth > 0 {
			current = next
			missingDepth++
			continue
		}
		info, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
				current = next
				missingDepth = 1
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			current = next
			continue
		}
		hops++
		if hops > maxControlPlaneSymlinkHops {
			return "", fmt.Errorf("too many symlink hops")
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if target == "" {
			return "", fmt.Errorf("empty symlink target")
		}
		if strings.HasPrefix(target, "/") {
			current = "/"
			missingDepth = 0
		}
		targetParts := splitControlPlanePathComponents(target)
		if len(targetParts)+len(queue) > maxControlPlanePathComponents {
			return "", fmt.Errorf("resolved path exceeds component bound")
		}
		newQueue := make([]string, 0, len(targetParts)+len(queue))
		newQueue = append(newQueue, targetParts...)
		newQueue = append(newQueue, queue...)
		queue = newQueue
	}
	return current, nil
}

func splitControlPlanePathComponents(path string) []string {
	raw := strings.Split(path, "/")
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func deduplicateAnchoredRoots(roots []ports.AnchoredRoot) []ports.AnchoredRoot {
	if len(roots) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(roots))
	result := make([]ports.AnchoredRoot, 0, len(roots))
	for _, root := range roots {
		if !root.Valid() {
			continue
		}
		if _, exists := seen[root.String()]; exists {
			continue
		}
		seen[root.String()] = struct{}{}
		result = append(result, root)
	}
	return result
}
