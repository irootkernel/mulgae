//go:build darwin && arm64

package herdr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"net"
	"os"
	"os/exec"
	"path/filepath"

	"sync"

	"syscall"
	"testing"
	"time"

	processadapter "github.com/irootkernel/mulgae/internal/adapters/process"
	runtimeadapter "github.com/irootkernel/mulgae/internal/adapters/runtime"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
	"golang.org/x/sys/unix"
)

type fakeProcessInspector struct {
	mu           sync.Mutex
	killZeroErr  map[int]error
	pgrpMembers  map[int][]int
	sessMembers  map[int][]int
	killCalls    []int
	pidKillCalls []int
	clearOnKill  bool
	sidByPID     map[int]int
	procInfo     map[int]processInfo
}

func newFakeProcessInspector() *fakeProcessInspector {
	return &fakeProcessInspector{
		killZeroErr: make(map[int]error),
		pgrpMembers: make(map[int][]int),
		sessMembers: make(map[int][]int),
		sidByPID:    make(map[int]int),
		procInfo:    make(map[int]processInfo),
	}
}

func (f *fakeProcessInspector) signalGroupZero(pid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.killZeroErr[pid]; ok {
		return err
	}
	return unix.ESRCH
}

func (f *fakeProcessInspector) signalGroupKill(pid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killCalls = append(f.killCalls, pid)
	if f.clearOnKill {
		f.killZeroErr[pid] = unix.ESRCH
		delete(f.pgrpMembers, pid)
		delete(f.sessMembers, pid)
	}
	return nil
}

func (f *fakeProcessInspector) signalPIDKill(pid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pidKillCalls = append(f.pidKillCalls, pid)
	return nil
}

func (f *fakeProcessInspector) sessionPIDs(sid int) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.sessMembers[sid]...), nil
}

func (f *fakeProcessInspector) pgrpPIDs(pgid int) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.pgrpMembers[pgid]...), nil
}

func (f *fakeProcessInspector) getSID(pid int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if sid, ok := f.sidByPID[pid]; ok {
		return sid, nil
	}
	return pid, nil
}

func (f *fakeProcessInspector) processInfo(pid int) (processInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if info, ok := f.procInfo[pid]; ok {
		return info, nil
	}
	return processInfo{}, nil
}

type fakeHerdrServer struct {
	mu           sync.Mutex
	sockPath     string
	ln           net.Listener
	terminals    map[string]*Terminal
	nextPaneNum  int
	screenByPane map[string]string

	helloGen        uint32
	helloVersion    string
	serverStopCalls int
	sendCalls       []SendParams
	waitCalls       []WaitParams
	killCalls       []string
	rmCalls         []string
	readCalls       []ReadParams
	runCalls        []RunParams
	dropRunReply    bool

	onStatus func(s *fakeHerdrServer) (StatusResult, *RPCError)
	onRun    func(s *fakeHerdrServer, params RunParams) (Terminal, *RPCError)
	onList   func(s *fakeHerdrServer, params ListParams) (ListResult, *RPCError, bool)
	onGet    func(s *fakeHerdrServer, addr string, conn net.Conn) (Terminal, *RPCError, bool)
	onSend   func(s *fakeHerdrServer, params SendParams) (SendResult, *RPCError)
	onWait   func(s *fakeHerdrServer, params WaitParams, conn net.Conn) (WaitResult, *RPCError, bool)
	onKill   func(s *fakeHerdrServer, addr string) (Terminal, *RPCError)
	onRM     func(s *fakeHerdrServer, addr string) (RemoveResult, *RPCError)
}

func startFakeHerdrServer(t *testing.T) *fakeHerdrServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "mhfakesrv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &fakeHerdrServer{
		sockPath:     sockPath,
		ln:           ln,
		terminals:    make(map[string]*Terminal),
		screenByPane: make(map[string]string),
		helloGen:     1,
		helloVersion: "0.1.20",
	}
	t.Cleanup(func() { _ = ln.Close() })
	go srv.serve()
	return srv
}

func (s *fakeHerdrServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *fakeHerdrServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	if !scanner.Scan() {
		return
	}
	var raw struct {
		ID     uint64          `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
		return
	}

	switch raw.Method {
	case "hello":
		s.mu.Lock()
		gen, ver := s.helloGen, s.helloVersion
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, HelloResult{
			Generation: gen,
			Version:    ver,
			Core:       CoreInfo{ID: "fake-core", Name: "test"},
			Methods:    requiredRPCMethods,
		})
	case "server.status":
		s.mu.Lock()
		onStatus := s.onStatus
		liveCount := uint(0)
		finCount := uint(0)
		for _, term := range s.terminals {
			if term.State == "live" {
				liveCount++
			} else {
				finCount++
			}
		}
		s.mu.Unlock()
		if onStatus != nil {
			res, rpcErr := onStatus(s)
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		writeRPCResult(conn, raw.ID, StatusResult{
			Core:     CoreInfo{ID: "fake-core", Name: "test"},
			Version:  "0.1.20",
			PID:      42424,
			UptimeMS: 100,
			Holder:   &HolderInfo{PID: 42425, Instance: "inst", Current: true, Terminals: liveCount},
			Holders:  []HolderInfo{{PID: 42425, Instance: "inst", Current: true, Terminals: liveCount}},
			Live:     liveCount,
			Finished: finCount,
		})
	case "server.stop":
		s.mu.Lock()
		s.serverStopCalls++
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, StopResult{Stopped: true})
	case "terminal.run":
		var params RunParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		s.runCalls = append(s.runCalls, params)
		onRun := s.onRun
		dropRunReply := s.dropRunReply
		s.mu.Unlock()
		if dropRunReply {
			return
		}
		if onRun != nil {
			res, rpcErr := onRun(s, params)
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		s.mu.Lock()
		s.nextPaneNum++
		addr := fmt.Sprintf("t%d", s.nextPaneNum)
		pid := uint32(50000 + s.nextPaneNum)
		term := &Terminal{
			Address:  addr,
			Argv:     params.Argv,
			CWD:      params.CWD,
			Labels:   params.Labels,
			State:    "live",
			PID:      &pid,
			Reported: true,
			Status:   &TerminalStatus{State: "idle"},
			Screen:   "exact",
			Cols:     200,
			Rows:     120,
		}
		s.terminals[addr] = term
		res := *term
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, res)
	case "terminal.get":
		var params TerminalRefParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		onGet := s.onGet
		s.mu.Unlock()
		if onGet != nil {
			res, rpcErr, skipWrite := onGet(s, params.Terminal, conn)
			if skipWrite {
				return
			}
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		s.mu.Lock()
		term, ok := s.terminals[params.Terminal]
		var copied Terminal
		if ok {
			copied = *term
		}
		s.mu.Unlock()
		if !ok {
			writeRPCError(conn, raw.ID, -32000, "not_found", "not_found", "")
			return
		}
		writeRPCResult(conn, raw.ID, copied)
	case "terminal.list":
		var params ListParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		onList := s.onList
		s.mu.Unlock()
		if onList != nil {
			res, rpcErr, skipWrite := onList(s, params)
			if skipWrite {
				return
			}
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		s.mu.Lock()
		out := make([]Terminal, 0, len(s.terminals))
		for _, term := range s.terminals {
			if !params.All && term.State != "live" {
				continue
			}
			matched := true
			for k, v := range params.Labels {
				if term.Labels[k] != v {
					matched = false
					break
				}
			}
			if matched {
				out = append(out, *term)
			}
		}
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, ListResult{Terminals: out})
	case "terminal.send":
		var params SendParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		s.sendCalls = append(s.sendCalls, params)
		onSend := s.onSend
		s.mu.Unlock()
		if onSend != nil {
			res, rpcErr := onSend(s, params)
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		started := true
		status := "idle"
		s.mu.Lock()
		term := s.terminals[params.Terminal]
		var turn uint64
		if term != nil {
			turn = term.Turn
			term.Status = &TerminalStatus{State: "working"}
		}
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, SendResult{Turn: turn, Started: &started, Status: &status})
	case "terminal.wait":
		var params WaitParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		s.waitCalls = append(s.waitCalls, params)
		onWait := s.onWait
		s.mu.Unlock()
		if onWait != nil {
			res, rpcErr, skipWrite := onWait(s, params, conn)
			if skipWrite {
				return
			}
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		s.mu.Lock()
		term := s.terminals[params.Terminal]
		res := WaitResult{Terminal: params.Terminal, Ended: true, Reason: "status"}
		if term != nil {
			if term.State == "finished" {
				res.Reason = "exit"
				res.ExitCode = term.ExitCode
				res.Signal = term.Signal
			} else if term.Status != nil {
				st := term.Status.State
				res.Status = &st
			}
			res.Turn = term.Turn
		}
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, res)
	case "terminal.kill":
		var params TerminalRefParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		s.killCalls = append(s.killCalls, params.Terminal)
		onKill := s.onKill
		s.mu.Unlock()
		if onKill != nil {
			res, rpcErr := onKill(s, params.Terminal)
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		s.mu.Lock()
		term, ok := s.terminals[params.Terminal]
		if !ok {
			s.mu.Unlock()
			writeRPCError(conn, raw.ID, -32000, "not_found", "not_found", "")
			return
		}
		term.State = "finished"
		sig := int32(unix.SIGHUP)
		term.Signal = &sig
		copied := *term
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, copied)
	case "terminal.read":
		var params ReadParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		s.readCalls = append(s.readCalls, params)
		text := s.screenByPane[params.Terminal]
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, ReadResult{Text: text, Complete: true, How: "screen"})
	case "terminal.rm":
		var params TerminalRefParams
		_ = json.Unmarshal(raw.Params, &params)
		s.mu.Lock()
		s.rmCalls = append(s.rmCalls, params.Terminal)
		onRM := s.onRM
		s.mu.Unlock()
		if onRM != nil {
			res, rpcErr := onRM(s, params.Terminal)
			if rpcErr != nil {
				writeRPCError(conn, raw.ID, rpcErr.Code, rpcErr.Message, rpcErr.Kind, rpcErr.Hint)
				return
			}
			writeRPCResult(conn, raw.ID, res)
			return
		}
		s.mu.Lock()
		delete(s.terminals, params.Terminal)
		s.mu.Unlock()
		writeRPCResult(conn, raw.ID, RemoveResult{Removed: params.Terminal})
	}
}

type offlineFixture struct {
	base          string
	sourceDir     string
	neutralDir    string
	nativeHome    string
	writableDir   string
	promptPath    string
	providerExec  string
	fakeExec      ResolvedExecutable
	launchBuilder ports.PaneLaunchBuilder
}

func newOfflineFixture(t *testing.T) offlineFixture {
	t.Helper()
	base := canonicalTempDir(t)
	f := offlineFixture{
		base:          base,
		sourceDir:     filepath.Join(base, "src"),
		neutralDir:    filepath.Join(base, "neutral"),
		nativeHome:    filepath.Join(base, "home"),
		writableDir:   filepath.Join(base, "ns"),
		providerExec:  filepath.Join(base, "bin", "fake-provider"),
		launchBuilder: processadapter.NewPaneLaunchBuilder(),
	}
	for _, dir := range []string{
		f.sourceDir,
		f.neutralDir,
		f.nativeHome,
		f.writableDir,
		filepath.Join(f.writableDir, "home"),
		filepath.Join(f.writableDir, "tmp"),
		filepath.Join(f.writableDir, "scratch", "input"),
		filepath.Dir(f.providerExec),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFakeBinary(t, f.providerExec, 0o755, []byte("#!/bin/sh\nexit 0\n"))
	fakeHC := filepath.Join(base, "bin", "hc")
	digest := writeFakeBinary(t, fakeHC, 0o755, []byte("#!/bin/sh\nexit 0\n"))
	f.fakeExec = ResolvedExecutable{Path: fakeHC, SHA256: digest}

	f.promptPath = filepath.Join(f.writableDir, "scratch", "input", "prompt.md")
	if err := os.WriteFile(f.promptPath, []byte("review prompt body\nNONCE=123456\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f offlineFixture) newTerminalRequest(
	t *testing.T,
	promptBytes []byte,
	initialInput string,
	requireOSC bool,
	startupTimeout time.Duration,
	totalTimeout time.Duration,
	checkIn time.Duration,
	labels map[string]string,
	bindLaunchDir bool,
) (ports.TerminalExecutionRequest, *os.File) {
	t.Helper()
	packet, err := ports.NewProviderPacketFromBytes(promptBytes)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := ports.NewTerminalProviderPacketBinding(packet)
	if err != nil {
		t.Fatal(err)
	}
	mustEnv := func(k, v string) ports.EnvironmentVariable {
		ev, err := ports.NewEnvironmentVariable(k, v)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	env := []ports.EnvironmentVariable{
		mustEnv("PATH", "/usr/bin:/bin"),
		mustEnv("HOME", filepath.Join(f.writableDir, "home")),
		mustEnv("TMPDIR", filepath.Join(f.writableDir, "tmp")),
		mustEnv("TERM", "xterm-256color"),
		mustEnv("COLORTERM", "truecolor"),
		mustEnv("TERM_PROGRAM", "ghostty"),
		mustEnv("LANG", "en_US.UTF-8"),
	}
	procReq, err := ports.NewProviderTerminalProcessRequest(
		f.providerExec,
		[]string{f.providerExec, "--flag"},
		env,
		f.neutralDir,
		binding,
		totalTimeout,
	)
	if err != nil {
		t.Fatal(err)
	}
	mustRoot := func(p string) ports.AnchoredRoot {
		r, err := ports.NewAnchoredRoot(p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	boundary, err := ports.NewLiveReadOnlyBoundary(
		[]ports.AnchoredRoot{
			mustRoot(f.sourceDir),
			mustRoot(f.neutralDir),
			mustRoot(filepath.Dir(f.promptPath)),
		},
		[]ports.AnchoredRoot{
			mustRoot(filepath.Join(f.nativeHome, ".grok")),
		},
		mustRoot(f.writableDir),
	)
	if err != nil {
		t.Fatal(err)
	}
	boundary, err = ports.NewLiveReadOnlyBoundaryWithPaneTTY(boundary, mustRoot(f.nativeHome))
	if err != nil {
		t.Fatal(err)
	}
	procReq, err = ports.NewLiveReadOnlyProcessRequest(procReq, boundary)
	if err != nil {
		t.Fatal(err)
	}
	var launchFile *os.File
	if bindLaunchDir {
		launchFile, err = os.Open(f.neutralDir)
		if err != nil {
			t.Fatal(err)
		}
		procReq, err = ports.NewNeutralBoundProcessRequest(procReq, mustRoot(f.neutralDir), launchFile)
		if err != nil {
			_ = launchFile.Close()
			t.Fatal(err)
		}
	}
	req, err := ports.NewTerminalExecutionRequest(ports.TerminalExecutionRequestInput{
		Process:             procReq,
		StartupTimeout:      startupTimeout,
		PromptFilePath:      mustRoot(f.promptPath),
		InitialInput:        initialInput,
		RequireOSCReporting: requireOSC,
		CheckInInterval:     checkIn,
		Columns:             160,
		Rows:                48,
		Labels:              labels,
	})
	if err != nil {
		if launchFile != nil {
			_ = launchFile.Close()
		}
		t.Fatal(err)
	}
	return req, launchFile
}

func (f offlineFixture) newFakeSession(t *testing.T, srv *fakeHerdrServer, inspector processInspector) *Session {
	t.Helper()
	nativeHomeRoot, err := ports.NewAnchoredRoot(f.nativeHome)
	if err != nil {
		t.Fatal(err)
	}
	baseDir := filepath.Join(f.base, "mgh-test")
	sess, err := NewSession(SessionOptions{
		Clock:                    runtimeadapter.SystemClock{},
		LaunchBuilder:            f.launchBuilder,
		NativeHome:               nativeHomeRoot,
		BaseDir:                  baseDir,
		InheritedHCSocket:        filepath.Join(f.base, "ambient-hc", "default.sock"),
		HasInheritedSocket:       true,
		AmbientTerminalSocket:    filepath.Join(f.base, "ambient-hc", "term.sock"),
		HasAmbientTerminalSocket: true,
		TeardownTimeout:          600 * time.Millisecond,
		DisableWatchdog:          true,
		DisableStaleReaper:       true,
		fakeSocketPath:           srv.sockPath,
		fakeExecutable:           &f.fakeExec,
		inspector:                inspector,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close(context.Background()) })
	return sess
}

func assertLaunchDirClosed(t *testing.T, f *os.File) {
	t.Helper()
	if f == nil {
		return
	}
	if _, err := f.Stat(); err == nil {
		t.Fatal("LaunchDirectory was NOT closed by RunTerminal")
	}
}

func TestOfflineRunnerIdleSendWorkingDoneAndCheckIns(t *testing.T) {
	t.Parallel()

	fix := newOfflineFixture(t)
	srv := startFakeHerdrServer(t)
	inspector := newFakeProcessInspector()
	sess := fix.newFakeSession(t, srv, inspector)

	waitAttempt := 0
	srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		term := s.terminals[params.Terminal]
		waitAttempt++
		if waitAttempt <= 2 {
			st := "working"
			return WaitResult{Terminal: params.Terminal, Ended: false, Reason: "timeout", Status: &st, Turn: term.Turn}, nil, false
		}
		term.Turn = 1
		term.Status = &TerminalStatus{State: "done"}
		s.screenByPane[params.Terminal] = "review completed"
		st := "done"
		return WaitResult{Terminal: params.Terminal, Ended: true, Reason: "status", Status: &st, Turn: 1}, nil, false
	}

	req, launchDir := fix.newTerminalRequest(
		t,
		[]byte("review prompt body\n"),
		"Read prompt.md and write role-report.md",
		true,
		2*time.Second,
		5*time.Second,
		100*time.Millisecond,
		map[string]string{"mulgae_registry": "gen-1"},
		true,
	)

	obs, err := sess.RunTerminal(context.Background(), req)
	assertLaunchDirClosed(t, launchDir)
	if err != nil {
		t.Fatalf("RunTerminal(): %v", err)
	}
	if !obs.Valid() || !obs.Reported() || obs.ExitedBeforeReport() {
		t.Fatalf("obs = %+v", obs)
	}
	status, ok := obs.ProgramStatus()
	if !ok || status != ports.TerminalProgramStatusDone {
		t.Fatalf("ProgramStatus = (%q, %t), want done", status, ok)
	}
	if obs.TurnCount() != 1 {
		t.Fatalf("TurnCount = %d, want 1", obs.TurnCount())
	}
	if !obs.ProcessObservation().TerminalSessionCompleted() || !obs.ProcessObservation().ProcessGroupAbsent() {
		t.Fatalf("process observation did not complete terminal teardown truthfully: %+v", obs.ProcessObservation())
	}
	if string(obs.ScreenCapture()) != "review completed" {
		t.Fatalf("ScreenCapture = %q, want %q", obs.ScreenCapture(), "review completed")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.sendCalls) != 1 || srv.sendCalls[0].If != "idle" {
		t.Fatalf("sendCalls = %+v", srv.sendCalls)
	}
	if len(srv.waitCalls) < 3 {
		t.Fatalf("expected >= 3 wait calls (2 timeout check-ins + done), got %d", len(srv.waitCalls))
	}
	if len(srv.killCalls) != 1 || len(srv.rmCalls) != 1 || len(srv.readCalls) != 1 || srv.readCalls[0].Lines != 0 {
		t.Fatalf("teardown RPC sequence mismatch: kill=%v read=%+v rm=%v", srv.killCalls, srv.readCalls, srv.rmCalls)
	}
}

func TestOfflineRunnerBlockedAuthAndError(t *testing.T) {
	t.Parallel()

	t.Run("blocked auth at startup skips terminal.send", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		sess := fix.newFakeSession(t, srv, newFakeProcessInspector())

		srv.onRun = func(s *fakeHerdrServer, params RunParams) (Terminal, *RPCError) {
			s.mu.Lock()
			defer s.mu.Unlock()
			pid := uint32(51001)
			term := &Terminal{
				Address:  "t1",
				Argv:     params.Argv,
				CWD:      params.CWD,
				Labels:   params.Labels,
				State:    "live",
				PID:      &pid,
				Reported: true,
				Status:   &TerminalStatus{State: "blocked", Kind: "auth", Msg: "login required"},
				Screen:   "exact",
			}
			s.terminals["t1"] = term
			return *term, nil
		}

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "do work", true, 2*time.Second, 5*time.Second, 0, nil, true)
		obs, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		if err != nil {
			t.Fatalf("RunTerminal(blocked auth): %v", err)
		}
		if status, _ := obs.ProgramStatus(); status != ports.TerminalProgramStatusBlocked {
			t.Fatalf("ProgramStatus = %q, want blocked", status)
		}
		if kind, _ := obs.BlockedKind(); kind != ports.TerminalBlockedKindAuth {
			t.Fatalf("BlockedKind = %q, want auth", kind)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.sendCalls) != 0 {
			t.Fatalf("terminal.send was called on blocked pane: %+v", srv.sendCalls)
		}
	})

	t.Run("error after send", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		sess := fix.newFakeSession(t, srv, newFakeProcessInspector())

		srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			term := s.terminals[params.Terminal]
			term.Turn = 1
			term.Status = &TerminalStatus{State: "error", Msg: "api error"}
			st := "error"
			return WaitResult{Terminal: params.Terminal, Ended: true, Reason: "status", Status: &st, Turn: 1}, nil, false
		}

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "do work", true, 2*time.Second, 5*time.Second, 0, nil, true)
		obs, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		if err != nil {
			t.Fatalf("RunTerminal(error): %v", err)
		}
		if status, _ := obs.ProgramStatus(); status != ports.TerminalProgramStatusError {
			t.Fatalf("ProgramStatus = %q, want error", status)
		}
	})
}

func TestOfflineRunnerPreReportedExitIndependentOfExitCode(t *testing.T) {
	t.Parallel()

	for _, code := range []int32{10, 125, 1} {
		t.Run(fmt.Sprintf("exit_%d", code), func(t *testing.T) {
			fix := newOfflineFixture(t)
			srv := startFakeHerdrServer(t)
			sess := fix.newFakeSession(t, srv, newFakeProcessInspector())

			srv.onRun = func(s *fakeHerdrServer, params RunParams) (Terminal, *RPCError) {
				s.mu.Lock()
				defer s.mu.Unlock()
				pid := uint32(52000 + code)
				exitVal := code
				term := &Terminal{
					Address:  "t1",
					Argv:     params.Argv,
					CWD:      params.CWD,
					Labels:   params.Labels,
					State:    "finished",
					PID:      &pid,
					ExitCode: &exitVal,
					Reported: false,
					Screen:   "exact",
				}
				s.terminals["t1"] = term
				return *term, nil
			}

			req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "do work", true, 2*time.Second, 5*time.Second, 0, nil, true)
			obs, err := sess.RunTerminal(context.Background(), req)
			assertLaunchDirClosed(t, launchDir)
			if err != nil {
				t.Fatalf("RunTerminal(exit=%d): %v", code, err)
			}
			if obs.Reported() || !obs.ExitedBeforeReport() {
				t.Fatalf("exit=%d: Reported=%t ExitedBeforeReport=%t, want false/true", code, obs.Reported(), obs.ExitedBeforeReport())
			}
			gotCode, hasCode := obs.ProcessObservation().ExitCode()
			if !hasCode || gotCode != int(code) {
				t.Fatalf("ExitCode = (%d, %t), want %d", gotCode, hasCode, code)
			}
			if obs.ProcessObservation().TerminalSessionCompleted() {
				t.Fatalf("pre-reported exit %d should not satisfy TerminalSessionCompleted", code)
			}
		})
	}
}

func TestOfflineRunnerCancellationAndTeardownFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("cancellation tears down cleanly", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		sess := fix.newFakeSession(t, srv, newFakeProcessInspector())

		waitEntered := make(chan struct{})
		var enteredOnce sync.Once
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
			enteredOnce.Do(func() { close(waitEntered) })
			<-release
			return WaitResult{}, nil, true
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-waitEntered
			cancel()
		}()

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 10*time.Second, 5*time.Second, nil, true)
		obs, err := sess.RunTerminal(ctx, req)
		assertLaunchDirClosed(t, launchDir)
		if err != nil {
			t.Fatalf("RunTerminal(cancel): %v", err)
		}
		if obs.ProcessObservation().Termination() != ports.ProcessTerminationCancelled {
			t.Fatalf("Termination = %q, want cancelled", obs.ProcessObservation().Termination())
		}
		if !obs.ProcessObservation().ProcessGroupAbsent() {
			t.Fatal("cancelled pane did not prove ProcessGroupAbsent")
		}
	})

	t.Run("stubborn PGID survivor fails closed with ProcessGroupCleanupFailed", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		inspector := newFakeProcessInspector()
		inspector.killZeroErr[50001] = nil
		sess := fix.newFakeSession(t, srv, inspector)

		srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			term := s.terminals[params.Terminal]
			term.Turn = 1
			term.Status = &TerminalStatus{State: "done"}
			st := "done"
			return WaitResult{Terminal: params.Terminal, Ended: true, Reason: "status", Status: &st, Turn: 1}, nil, false
		}

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, nil, true)
		obs, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		var procErr *ports.ProcessExecutionError
		if !errors.As(err, &procErr) || procErr.PrimaryCause() != domain.DiagnosticCauseProcessGroupCleanupFailed {
			t.Fatalf("teardown survivor err = %v, want ProcessExecutionError(%s)", err, domain.DiagnosticCauseProcessGroupCleanupFailed)
		}
		if obs.LaunchNotDispatched() || obs.ProcessObservation().ProcessGroupAbsent() {
			t.Fatal("started pane with a survivor must not prove an undispatched launch or teardown")
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.rmCalls) != 0 {
			t.Fatalf("terminal.rm must not be called when survivor persists: %v", srv.rmCalls)
		}
	})

	t.Run("stubborn KERN_PROC_SESSION survivor fails closed even when PGID is ESRCH", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		inspector := newFakeProcessInspector()
		inspector.killZeroErr[50001] = unix.ESRCH
		inspector.sessMembers[50001] = []int{59999}
		sess := fix.newFakeSession(t, srv, inspector)

		srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			term := s.terminals[params.Terminal]
			term.Turn = 1
			term.Status = &TerminalStatus{State: "done"}
			st := "done"
			return WaitResult{Terminal: params.Terminal, Ended: true, Reason: "status", Status: &st, Turn: 1}, nil, false
		}

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, nil, true)
		_, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		var procErr *ports.ProcessExecutionError
		if !errors.As(err, &procErr) || procErr.PrimaryCause() != domain.DiagnosticCauseProcessGroupCleanupFailed {
			t.Fatalf("session survivor err = %v, want ProcessExecutionError(%s)", err, domain.DiagnosticCauseProcessGroupCleanupFailed)
		}
	})

	t.Run("cancellation mid-terminal.run waits post-write grace and tears down cleanly", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		inspector := newFakeProcessInspector()
		sess := fix.newFakeSession(t, srv, inspector)

		runEntered := make(chan struct{})
		var runOnce sync.Once
		srv.onRun = func(s *fakeHerdrServer, params RunParams) (Terminal, *RPCError) {
			runOnce.Do(func() { close(runEntered) })
			time.Sleep(60 * time.Millisecond)
			s.mu.Lock()
			defer s.mu.Unlock()
			pid := uint32(56001)
			term := &Terminal{
				Address:  "t1",
				Argv:     params.Argv,
				CWD:      params.CWD,
				Labels:   params.Labels,
				State:    "live",
				PID:      &pid,
				Reported: true,
				Status:   &TerminalStatus{State: "idle"},
				Screen:   "exact",
			}
			s.terminals["t1"] = term
			return *term, nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-runEntered
			cancel()
		}()

		labels := map[string]string{"mulgae_registry": "gen-mid-cancel"}
		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, labels, true)
		obs, err := sess.RunTerminal(ctx, req)
		assertLaunchDirClosed(t, launchDir)
		if err != nil {
			t.Fatalf("RunTerminal(mid-run cancel): %v", err)
		}
		if obs.LaunchNotDispatched() {
			t.Fatal("mid-run cancellation after terminal.run reply must not claim LaunchNotDispatched")
		}
		if obs.ProcessObservation().Termination() != ports.ProcessTerminationCancelled {
			t.Fatalf("Termination = %q, want cancelled", obs.ProcessObservation().Termination())
		}
		if !obs.ProcessObservation().ProcessGroupAbsent() {
			t.Fatal("mid-run cancelled pane did not prove ProcessGroupAbsent")
		}
		srv.mu.Lock()
		sendCount := len(srv.sendCalls)
		killCount := len(srv.killCalls)
		rmCount := len(srv.rmCalls)
		srv.mu.Unlock()
		if sendCount != 0 || killCount != 1 || rmCount != 1 {
			t.Fatalf("unexpected RPC counts on mid-run cancel: send=%d kill=%d rm=%d", sendCount, killCount, rmCount)
		}
		if err := sess.DrainLabeledPanes(context.Background(), "mulgae_registry", "gen-mid-cancel"); err != nil {
			t.Fatalf("DrainLabeledPanes after mid-run cancel: %v", err)
		}
	})

	t.Run("unanswered terminal.run settles when pane registers asynchronously during drain", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		inspector := newFakeProcessInspector()
		sess := fix.newFakeSession(t, srv, inspector)

		srv.dropRunReply = true
		listCalls := 0
		srv.onList = func(s *fakeHerdrServer, params ListParams) (ListResult, *RPCError, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			listCalls++
			if listCalls == 1 && len(s.runCalls) == 1 {
				// Simulate herdr-core still spawning the PTY on the first immediate
				// list probe, then registering the nonce-labeled pane before the next poll.
				pid := uint32(56002)
				runParams := s.runCalls[0]
				go func() {
					time.Sleep(30 * time.Millisecond)
					s.mu.Lock()
					s.terminals["t1"] = &Terminal{
						Address: "t1",
						Argv:    runParams.Argv,
						CWD:     runParams.CWD,
						Labels:  runParams.Labels,
						State:   "live",
						PID:     &pid,
					}
					s.mu.Unlock()
				}()
				return ListResult{Terminals: nil}, nil, false
			}
			out := make([]Terminal, 0, len(s.terminals))
			for _, term := range s.terminals {
				if !params.All && term.State != "live" {
					continue
				}
				matched := true
				for k, v := range params.Labels {
					if term.Labels[k] != v {
						matched = false
						break
					}
				}
				if matched {
					out = append(out, *term)
				}
			}
			return ListResult{Terminals: out}, nil, false
		}

		labels := map[string]string{"mulgae_registry": "gen-async-drop"}
		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, labels, true)
		_, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		var procErr *ports.ProcessExecutionError
		if !errors.As(err, &procErr) || procErr.PrimaryCause() != domain.DiagnosticCauseLifecycleReceiptInvalid {
			t.Fatalf("async-settled dropped reply err = %v, want ProcessExecutionError(primary=%s)",
				err, domain.DiagnosticCauseLifecycleReceiptInvalid)
		}
		if cleanupCause, hasCleanup := procErr.CleanupCause(); hasCleanup {
			t.Fatalf("async-settled dropped reply unexpected cleanup cause = %s", cleanupCause)
		}
		if err := sess.DrainLabeledPanes(context.Background(), "mulgae_registry", "gen-async-drop"); err != nil {
			t.Fatalf("DrainLabeledPanes after async settle: %v", err)
		}
		if err := sess.Close(context.Background()); err != nil {
			t.Fatalf("Close after async settle: %v", err)
		}
	})

	t.Run("unanswered terminal.run fails closed when pane never registers within settle window", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		inspector := newFakeProcessInspector()
		sess := fix.newFakeSession(t, srv, inspector)
		srv.dropRunReply = true

		labels := map[string]string{"mulgae_registry": "gen-never-reg"}
		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, labels, true)
		_, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		var procErr *ports.ProcessExecutionError
		if !errors.As(err, &procErr) || procErr.PrimaryCause() != domain.DiagnosticCauseProcessGroupCleanupFailed {
			t.Fatalf("never-registered unanswered run err = %v, want ProcessExecutionError(%s)",
				err, domain.DiagnosticCauseProcessGroupCleanupFailed)
		}
		if drainErr := sess.DrainLabeledPanes(context.Background(), "mulgae_registry", "gen-never-reg"); drainErr == nil {
			t.Fatal("DrainLabeledPanes unexpectedly succeeded when unanswered terminal.run never registered")
		}
	})

	t.Run("pre-write cancellation reports LaunchNotDispatched without unanswered nonce", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		inspector := newFakeProcessInspector()
		sess := fix.newFakeSession(t, srv, inspector)
		if _, err := sess.RuntimeIdentity(context.Background()); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		labels := map[string]string{"mulgae_registry": "gen-pre-cancel"}
		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, labels, true)
		obs, err := sess.RunTerminal(ctx, req)
		assertLaunchDirClosed(t, launchDir)
		if err != nil {
			t.Fatalf("RunTerminal(pre-cancelled): %v", err)
		}
		if !obs.LaunchNotDispatched() || obs.ProcessObservation().Termination() != ports.ProcessTerminationCancelled {
			t.Fatalf("unexpected pre-cancelled obs: notDispatched=%t term=%q",
				obs.LaunchNotDispatched(), obs.ProcessObservation().Termination())
		}
		if err := sess.DrainLabeledPanes(context.Background(), "mulgae_registry", "gen-pre-cancel"); err != nil {
			t.Fatalf("DrainLabeledPanes after pre-cancelled launch: %v", err)
		}
	})
}

func TestOfflineLabelScopedDrainAndIdempotentClose(t *testing.T) {
	t.Parallel()

	fix := newOfflineFixture(t)
	srv := startFakeHerdrServer(t)
	inspector := newFakeProcessInspector()
	sess := fix.newFakeSession(t, srv, inspector)

	id, err := sess.RuntimeIdentity(context.Background())
	if err != nil || !id.Valid() || id.Version() != "0.1.20" || id.Generation() != 1 {
		t.Fatalf("RuntimeIdentity() = (%+v, %v)", id, err)
	}

	pidA, pidB := uint32(55001), uint32(55002)
	srv.mu.Lock()
	srv.terminals["t-a"] = &Terminal{Address: "t-a", State: "live", PID: &pidA, Labels: map[string]string{"mulgae_registry": "gen-a"}}
	srv.terminals["t-b"] = &Terminal{Address: "t-b", State: "live", PID: &pidB, Labels: map[string]string{"mulgae_registry": "gen-b"}}
	srv.mu.Unlock()

	inspector.killZeroErr[int(pidA)] = nil
	if err := sess.DrainLabeledPanes(context.Background(), "mulgae_registry", "gen-a"); err == nil {
		t.Fatal("DrainLabeledPanes succeeded while t-a survived")
	}
	srv.mu.Lock()
	if srv.serverStopCalls != 0 {
		t.Fatalf("DrainLabeledPanes called server.stop (%d)", srv.serverStopCalls)
	}
	if _, stillB := srv.terminals["t-b"]; !stillB {
		t.Fatal("DrainLabeledPanes touched unrelated label gen-b")
	}
	if len(srv.rmCalls) != 0 {
		t.Fatalf("DrainLabeledPanes called rm on surviving pane: %v", srv.rmCalls)
	}
	srv.mu.Unlock()

	inspector.mu.Lock()
	inspector.killZeroErr[int(pidA)] = unix.ESRCH
	inspector.mu.Unlock()
	if err := sess.DrainLabeledPanes(context.Background(), "mulgae_registry", "gen-a"); err != nil {
		t.Fatalf("DrainLabeledPanes retry: %v", err)
	}
	srv.mu.Lock()
	if srv.serverStopCalls != 0 {
		t.Fatalf("DrainLabeledPanes retry called server.stop (%d)", srv.serverStopCalls)
	}
	if _, existsA := srv.terminals["t-a"]; existsA {
		t.Fatal("t-a was not removed after drain retry")
	}
	if _, existsB := srv.terminals["t-b"]; !existsB {
		t.Fatal("t-b was removed by gen-a drain")
	}
	srv.mu.Unlock()

	if err := sess.Close(context.Background()); err != nil {
		t.Fatalf("Close #1: %v", err)
	}
	if err := sess.Close(context.Background()); err != nil {
		t.Fatalf("Close #2 (idempotent): %v", err)
	}
	srv.mu.Lock()
	stopCalls := srv.serverStopCalls
	srv.mu.Unlock()
	if stopCalls != 1 {
		t.Fatalf("server.stop called %d times, want 1", stopCalls)
	}
	req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "after close", true, time.Second, 3*time.Second, 0, nil, true)
	_, err = sess.RunTerminal(context.Background(), req)
	assertLaunchDirClosed(t, launchDir)
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("RunTerminal after Close err = %v, want ErrSessionClosed", err)
	}
}

func TestOfflineCloseNeverStartedIsNoOp(t *testing.T) {
	t.Parallel()

	fix := newOfflineFixture(t)
	nativeHomeRoot, err := ports.NewAnchoredRoot(fix.nativeHome)
	if err != nil {
		t.Fatal(err)
	}
	baseDir := filepath.Join(fix.base, "never-created-base")
	sess, err := NewSession(SessionOptions{
		Clock:         runtimeadapter.SystemClock{},
		LaunchBuilder: fix.launchBuilder,
		NativeHome:    nativeHomeRoot,
		BaseDir:       baseDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Close(context.Background()); err != nil {
		t.Fatalf("Close(idle) #1: %v", err)
	}
	if err := sess.Close(context.Background()); err != nil {
		t.Fatalf("Close(idle) #2: %v", err)
	}
	if _, err := os.Lstat(baseDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Close on never-started session created baseDir: %v", err)
	}
	req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "hi", true, time.Second, 3*time.Second, 0, nil, true)
	_, err = sess.RunTerminal(context.Background(), req)
	assertLaunchDirClosed(t, launchDir)
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("RunTerminal after idle Close err = %v, want ErrSessionClosed", err)
	}
}

func TestOfflineStaleSessionReaper(t *testing.T) {
	t.Parallel()

	base := filepath.Join(canonicalTempDir(t), "mgh-reaper")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}

	deadCmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := deadCmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := deadCmd.Process.Pid
	deadDir := filepath.Join(base, "0000000000000001")
	if err := os.Mkdir(deadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerLockAtomic(deadDir, ownerLockRecord{
		Version:        ownerLockVersion,
		SessionID:      "0000000000000001",
		OwnerPID:       deadPID,
		OwnerStartSec:  1,
		OwnerStartUsec: 1,
		SocketPath:     filepath.Join(deadDir, "s.sock"),
	}); err != nil {
		t.Fatal(err)
	}

	selfPID := os.Getpid()
	selfSec, selfUsec, alive, err := processStartTime(selfPID)
	if err != nil || !alive {
		t.Fatalf("processStartTime(self): alive=%t err=%v", alive, err)
	}
	liveDir := filepath.Join(base, "0000000000000002")
	if err := os.Mkdir(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerLockAtomic(liveDir, ownerLockRecord{
		Version:        ownerLockVersion,
		SessionID:      "0000000000000002",
		OwnerPID:       selfPID,
		OwnerStartSec:  selfSec,
		OwnerStartUsec: selfUsec,
		SocketPath:     filepath.Join(liveDir, "s.sock"),
	}); err != nil {
		t.Fatal(err)
	}

	staleChild := exec.Command("/bin/sleep", "30")
	staleChild.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := staleChild.Start(); err != nil {
		t.Fatal(err)
	}
	staleReaped := make(chan struct{})
	go func() {
		_ = staleChild.Wait()
		close(staleReaped)
	}()
	t.Cleanup(func() {
		select {
		case <-staleReaped:
			return
		default:
			_ = unix.Kill(-staleChild.Process.Pid, unix.SIGKILL)
			<-staleReaped
		}
	})
	childSec, childUsec, childAlive, err := processStartTime(staleChild.Process.Pid)
	if err != nil || !childAlive {
		t.Fatalf("processStartTime(staleChild): alive=%t err=%v", childAlive, err)
	}

	reusedDir := filepath.Join(base, "0000000000000003")
	if err := os.Mkdir(reusedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerLockAtomic(reusedDir, ownerLockRecord{
		Version:        ownerLockVersion,
		SessionID:      "0000000000000003",
		OwnerPID:       selfPID,
		OwnerStartSec:  selfSec - 100,
		OwnerStartUsec: selfUsec,
		CorePID:        staleChild.Process.Pid,
		CoreStartSec:   childSec,
		CoreStartUsec:  childUsec,
		SocketPath:     filepath.Join(reusedDir, "s.sock"),
	}); err != nil {
		t.Fatal(err)
	}

	otherDir := filepath.Join(base, "keep-me")
	if err := os.Mkdir(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := ReapStaleSessions(context.Background(), base); err != nil {
		t.Fatalf("ReapStaleSessions(): %v", err)
	}
	<-staleReaped

	if _, err := os.Lstat(deadDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dead owner session dir still exists: %v", err)
	}
	if _, err := os.Lstat(reusedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PID-reuse stale session dir still exists: %v", err)
	}
	if _, err := os.Lstat(liveDir); err != nil {
		t.Fatalf("live session dir was unexpectedly removed: %v", err)
	}
	if _, err := os.Lstat(otherDir); err != nil {
		t.Fatalf("unrelated dir was unexpectedly removed: %v", err)
	}
	if err := unix.Kill(-staleChild.Process.Pid, 0); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("stale child process survived reaper: %v", err)
	}
}

func TestOfflineRunnerStartupTimeoutTotalTimeoutAndPromptMutation(t *testing.T) {
	t.Parallel()

	t.Run("startup timeout when pane never reports", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		sess := fix.newFakeSession(t, srv, newFakeProcessInspector())

		srv.onRun = func(s *fakeHerdrServer, params RunParams) (Terminal, *RPCError) {
			s.mu.Lock()
			defer s.mu.Unlock()
			pid := uint32(53001)
			term := &Terminal{Address: "t1", State: "live", PID: &pid, Reported: false, Screen: "exact"}
			s.terminals["t1"] = term
			return *term, nil
		}
		srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
			time.Sleep(40 * time.Millisecond)
			return WaitResult{Terminal: params.Terminal, Ended: false, Reason: "timeout"}, nil, false
		}

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 120*time.Millisecond, 2*time.Second, 50*time.Millisecond, nil, true)
		obs, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		if err != nil {
			t.Fatalf("RunTerminal(startup timeout): %v", err)
		}
		if obs.ProcessObservation().Termination() != ports.ProcessTerminationTimedOut {
			t.Fatalf("Termination = %q, want timed_out", obs.ProcessObservation().Termination())
		}
		if !obs.ProcessObservation().ProcessGroupAbsent() {
			t.Fatal("startup timeout did not prove ProcessGroupAbsent")
		}
	})

	t.Run("post-teardown prompt file mutation fails closed", func(t *testing.T) {
		fix := newOfflineFixture(t)
		srv := startFakeHerdrServer(t)
		sess := fix.newFakeSession(t, srv, newFakeProcessInspector())

		srv.onWait = func(s *fakeHerdrServer, params WaitParams, _ net.Conn) (WaitResult, *RPCError, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			term := s.terminals[params.Terminal]
			term.Turn = 1
			term.Status = &TerminalStatus{State: "done"}

			_ = os.Chmod(fix.promptPath, 0o600)
			_ = os.WriteFile(fix.promptPath, []byte("tampered prompt body!!\n"), 0o400)
			st := "done"
			return WaitResult{Terminal: params.Terminal, Ended: true, Reason: "status", Status: &st, Turn: 1}, nil, false
		}

		req, launchDir := fix.newTerminalRequest(t, []byte("review prompt body\n"), "work", true, 2*time.Second, 5*time.Second, 0, nil, true)
		_, err := sess.RunTerminal(context.Background(), req)
		assertLaunchDirClosed(t, launchDir)
		var procErr *ports.ProcessExecutionError
		if !errors.As(err, &procErr) || procErr.PrimaryCause() != domain.DiagnosticCausePromptFilePostEndFailed {
			t.Fatalf("post-teardown prompt mutation err = %v, want ProcessExecutionError(%s)", err, domain.DiagnosticCausePromptFilePostEndFailed)
		}
	})
}

type scriptedClock struct {
	mu    sync.Mutex
	times []time.Time
	idx   int
}

func (c *scriptedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.idx >= len(c.times) {
		return c.times[len(c.times)-1]
	}
	t := c.times[c.idx]
	c.idx++
	return t
}

type clearingProcessInspector struct {
	*fakeProcessInspector
}

func (c *clearingProcessInspector) signalGroupKill(pid int) error {
	if err := c.fakeProcessInspector.signalGroupKill(pid); err != nil {
		return err
	}
	c.fakeProcessInspector.mu.Lock()
	delete(c.fakeProcessInspector.procInfo, pid)
	c.fakeProcessInspector.mu.Unlock()
	return nil
}
