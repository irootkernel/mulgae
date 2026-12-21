// The offline integration fixture implements the herdr-core RPC operations
// needed by Mulgae and runs the actual argv trampoline in a child session.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/irootkernel/mulgae/internal/adapters/herdr"
)

type pane struct {
	terminal herdr.Terminal
	stdin    io.WriteCloser
	done     chan struct{}
}

type daemon struct {
	mu                 sync.Mutex
	listener           net.Listener
	panes              map[string]*pane
	next               int
	qualificationDrain qualificationDrain
}

type qualificationDrain struct {
	Pane, NamespaceRoot, RuntimeRoot, Socket string
	PID                                      int
	paneRemoved                              bool
}

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

var observerSocket, observePaneLifecycle string

type fixtureConfig struct {
	ObserverSocket       string `json:"observer_socket"`
	ObservePaneLifecycle string `json:"observe_pane_lifecycle"`
}

func loadFixtureConfig() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	raw, err := os.ReadFile(exe + ".fixture.json")
	if errors.Is(err, os.ErrNotExist) {
		if resolved, evalErr := filepath.EvalSymlinks(exe); evalErr == nil && resolved != exe {
			raw, err = os.ReadFile(resolved + ".fixture.json")
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		panic(err)
	}
	var cfg fixtureConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		panic(err)
	}
	observerSocket = cfg.ObserverSocket
	observePaneLifecycle = cfg.ObservePaneLifecycle
}

func main() {
	loadFixtureConfig()
	if observePaneLifecycle == "journal" {
		if err := recordInvocation("core-start", ""); err != nil {
			panic(err)
		}
	}
	if len(os.Args) != 2 || os.Args[1] != "serve" {
		os.Exit(2)
	}
	listener, err := net.Listen("unix", os.Getenv("HC_SOCKET"))
	if err != nil {
		panic(err)
	}
	d := daemon{listener: listener, panes: make(map[string]*pane)}
	for {
		connection, err := listener.Accept()
		if err != nil {
			d.stopPanes()
			return
		}
		go d.handle(connection)
	}
}

func (d *daemon) handle(connection net.Conn) {
	defer connection.Close()
	var req request
	if json.NewDecoder(connection).Decode(&req) != nil {
		return
	}
	var result any
	err := d.recordRequest(req)
	if err == nil {
		result, err = d.call(req)
	}
	wire := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if err != nil {
		wire["error"] = map[string]any{"code": -32000, "message": err.Error(), "data": map[string]string{"kind": err.Error()}}
	} else {
		wire["result"] = result
	}
	_ = json.NewEncoder(connection).Encode(wire)
	if req.Method == "server.stop" {
		_ = d.listener.Close()
	}
}

func (d *daemon) recordRequest(req request) error {
	if observePaneLifecycle != "journal" {
		return nil
	}
	var namespace string
	if strings.HasPrefix(req.Method, "terminal.") && len(req.Params) != 0 {
		var target struct {
			Argv     []string `json:"argv"`
			Terminal string   `json:"terminal"`
		}
		if err := json.Unmarshal(req.Params, &target); err != nil {
			return err
		}
		if target.Terminal != "" {
			d.mu.Lock()
			if p := d.panes[target.Terminal]; p != nil {
				target.Argv = p.terminal.Argv
			}
			d.mu.Unlock()
		}
		if len(target.Argv) != 0 {
			namespace = paneNamespace(target.Argv)
			if namespace == "" {
				return fmt.Errorf("unattributed fixture core request %s", req.Method)
			}
		}
	}
	return recordInvocation("core:"+req.Method, namespace)
}

func recordInvocation(purpose, namespace string) error {
	payload, err := json.Marshal(map[string]any{
		"observation": map[string]string{"purpose": purpose, "namespace": namespace},
	})
	if err != nil {
		return err
	}
	return relayObservation(payload)
}

func (d *daemon) call(req request) (any, error) {
	switch req.Method {
	case "hello":
		return herdr.HelloResult{Generation: 1, Version: "0.1.0", Core: herdr.CoreInfo{ID: "hc", Name: "herdr-core"}, Methods: []string{
			"hello", "server.status", "server.stop", "terminal.run", "terminal.list", "terminal.get", "terminal.kill",
			"terminal.rm", "terminal.read", "terminal.send", "terminal.wait",
		}}, nil
	case "server.status":
		return herdr.StatusResult{Version: "0.1.0", PID: uint32(os.Getpid())}, nil
	case "server.stop":
		return herdr.StopResult{Stopped: true}, nil
	case "terminal.run":
		var params herdr.RunParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, err
		}
		return d.run(params)
	case "terminal.list":
		var params herdr.ListParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, err
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		terminals := []herdr.Terminal{}
		for _, p := range d.panes {
			matches := true
			for key, value := range params.Labels {
				matches = matches && p.terminal.Labels[key] == value
			}
			if matches && (params.All || p.terminal.State != "finished") {
				terminals = append(terminals, p.terminal)
			}
		}
		return herdr.ListResult{Terminals: terminals}, nil
	}
	var params herdr.SendParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return nil, err
	}
	d.mu.Lock()
	p, ok := d.panes[params.Terminal]
	if !ok {
		d.mu.Unlock()
		return nil, fmt.Errorf("not_found")
	}
	terminal := p.terminal
	d.mu.Unlock()
	switch req.Method {
	case "terminal.get":
		return terminal, nil
	case "terminal.send":
		if terminal.State == "finished" {
			return nil, fmt.Errorf("finished")
		}
		if params.If == "idle" && (terminal.Status == nil || terminal.Status.State != "idle") {
			return nil, fmt.Errorf("status_mismatch")
		}
		if _, err := fmt.Fprintln(p.stdin, params.Text); err != nil {
			return nil, err
		}
		return herdr.SendResult{Turn: terminal.Turn + 1}, nil
	case "terminal.wait":
		select {
		case <-p.done:
		case <-time.After(15 * time.Millisecond):
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		terminal = p.terminal
		reason := "timeout"
		var status *string
		ended := terminal.State == "finished"
		if ended {
			reason = "exit"
		} else if terminal.Status != nil && terminal.Status.State != "working" {
			reason, status = "status", &terminal.Status.State
		}
		return herdr.WaitResult{Terminal: terminal.Address, Ended: ended, Reason: reason, Status: status, Turn: terminal.Turn, ExitCode: terminal.ExitCode, Signal: terminal.Signal, Children: []herdr.WaitResult{}}, nil
	case "terminal.kill":
		if terminal.PID != nil {
			_ = syscall.Kill(-int(*terminal.PID), syscall.SIGHUP)
		}
		select {
		case <-p.done:
		case <-time.After(time.Second):
			return nil, fmt.Errorf("fixture kill deadline")
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		return p.terminal, nil
	case "terminal.rm":
		if terminal.State != "finished" {
			return nil, fmt.Errorf("live")
		}
		d.mu.Lock()
		delete(d.panes, terminal.Address)
		if d.qualificationDrain.Pane == terminal.Address {
			d.qualificationDrain.paneRemoved = true
		}
		d.mu.Unlock()
		recordPaneLifecycle("removed", terminal.Argv)
		return herdr.RemoveResult{Removed: terminal.Address}, nil
	case "terminal.read":
		return herdr.ReadResult{Text: terminal.Screen, Complete: true, How: "terminal"}, nil
	default:
		return nil, fmt.Errorf("unsupported method %s", req.Method)
	}
}

func (d *daemon) run(params herdr.RunParams) (herdr.Terminal, error) {
	if len(params.Argv) == 0 {
		return herdr.Terminal{}, fmt.Errorf("missing terminal argv")
	}
	if err := d.observeQualificationDrainBeforeLaunch(params.Argv); err != nil {
		return herdr.Terminal{}, reportQualificationWitnessError(err)
	}
	d.mu.Lock()
	d.next++
	id := "fixture-" + strconv.Itoa(d.next)
	d.mu.Unlock()
	witness, err := prepareQualificationDrainWitness(params.Argv)
	if err != nil {
		return herdr.Terminal{}, reportQualificationWitnessError(err)
	}
	cmd := exec.Command(params.Argv[0], params.Argv[1:]...)
	cmd.Env = append(os.Environ(), "HC_TERMINAL_ID="+id)
	cmd.Dir = params.CWD
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	master, slave, err := openTerminal()
	if err != nil {
		return herdr.Terminal{}, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	started := uint64(time.Now().UnixMilli())
	err = cmd.Start()
	_ = slave.Close()
	if err != nil {
		_ = master.Close()
		return herdr.Terminal{}, err
	}
	d.mu.Lock()
	pid := uint32(cmd.Process.Pid)
	terminal := herdr.Terminal{Address: id, Argv: params.Argv, CWD: params.CWD, State: "running", Labels: params.Labels, PID: &pid, CreatedMS: started}
	p := &pane{terminal: terminal, stdin: master, done: make(chan struct{})}
	d.panes[id] = p
	if witness.Socket != "" {
		witness.Pane, witness.PID = id, int(pid)
		d.qualificationDrain = witness
	}
	d.mu.Unlock()
	recordPaneLifecycle("started", terminal.Argv)

	outputDone := make(chan struct{})
	go func() {
		defer close(outputDone)
		defer master.Close()
		scanner := bufio.NewScanner(master)
		scanner.Buffer(make([]byte, 4096), 4<<20)
		for scanner.Scan() {
			d.ingest(p, scanner.Text())
		}
	}()
	go func() {
		_ = cmd.Wait()
		<-outputDone
		d.mu.Lock()
		defer d.mu.Unlock()
		p.terminal.State, p.terminal.PID = "finished", nil
		if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			sig := int32(status.Signal())
			p.terminal.Signal = &sig
		} else {
			exit := int32(cmd.ProcessState.ExitCode())
			p.terminal.ExitCode = &exit
		}
		when := uint64(time.Now().UnixMilli())
		p.terminal.FinishedMS = &when
		close(p.done)
	}()
	return terminal, nil
}

// openTerminal gives the real launcher one owned controlling PTY.
func openTerminal() (*os.File, *os.File, error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	master := os.NewFile(uintptr(fd), "fixture PTY")
	fail := func(err error) (*os.File, *os.File, error) {
		_ = master.Close()
		return nil, nil, err
	}
	for _, request := range []uintptr{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK} {
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, 0); errno != 0 {
			return fail(errno)
		}
	}
	var name [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		return fail(errno)
	}
	path, _, _ := strings.Cut(string(name[:]), "\x00")
	slaveFD, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	return master, os.NewFile(uintptr(slaveFD), path), nil
}

func (d *daemon) ingest(p *pane, line string) {
	if raw, ok := strings.CutPrefix(line, "MULGAE_FIXTURE_OBSERVE "); ok {
		reply := "rejected"
		if relayObservation([]byte(raw)) == nil {
			reply = "acknowledged"
		}
		_, _ = fmt.Fprintln(p.stdin, reply)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var status herdr.TerminalStatus
	switch line {
	case "MULGAE_FIXTURE_IDLE":
		status.State = "idle"
	case "MULGAE_FIXTURE_WORKING":
		status.State = "working"
	case "MULGAE_FIXTURE_DONE":
		status.State = "done"
		p.terminal.Turn++
	case "MULGAE_FIXTURE_BLOCKED_AUTH":
		status.State, status.Kind = "blocked", "auth"
	case "MULGAE_FIXTURE_BLOCKED_QUOTA":
		status.State, status.Kind = "blocked", "quota"
	case "MULGAE_FIXTURE_BLOCKED_RATE_LIMIT":
		status.State, status.Kind = "blocked", "rate_limit"
	case "MULGAE_FIXTURE_BLOCKED_PERMISSION":
		status.State, status.Kind = "blocked", "permission"
	case "MULGAE_FIXTURE_ERROR":
		status.State = "error"
	default:
		p.terminal.Screen += line + "\n"
		return
	}
	now := uint64(time.Now().UnixMilli())
	p.terminal.Reported, p.terminal.Status, p.terminal.StatusMS = true, &status, &now
}

func recordPaneLifecycle(event string, argv []string) {
	if observePaneLifecycle == "" || observePaneLifecycle == "journal" {
		return
	}
	if namespace := paneNamespace(argv); namespace != "" {
		payload, err := json.Marshal(map[string]string{"pane_event": event, "namespace": namespace})
		if err == nil {
			_ = relayObservation(payload) // The test checks the resulting pane journal.
		}
	}
}

func paneNamespace(argv []string) string {
	if auth := fixtureArgValue(argv, "--auth-file"); auth != "" {
		return filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(auth))))
	}
	return ""
}

// relayObservation connects two test-owned processes outside the pane guard.
func relayObservation(raw []byte) error {
	conn, err := net.DialTimeout("unix", observerSocket, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		return err
	}
	var acknowledged bool
	if err := json.NewDecoder(conn).Decode(&acknowledged); err != nil {
		return err
	}
	if !acknowledged {
		return fmt.Errorf("fixture observation refused")
	}
	return nil
}

func (d *daemon) stopPanes() {
	d.mu.Lock()
	panes := make([]*pane, 0, len(d.panes))
	for _, p := range d.panes {
		if p.terminal.PID != nil {
			_ = syscall.Kill(-int(*p.terminal.PID), syscall.SIGKILL)
		}
		panes = append(panes, p)
	}
	d.mu.Unlock()
	for _, p := range panes {
		<-p.done
	}
}

func fixtureArgValue(argv []string, flag string) string {
	for index, arg := range argv[:len(argv)-1] {
		if arg == flag {
			return argv[index+1]
		}
	}
	return ""
}

func prepareQualificationDrainWitness(argv []string) (qualificationDrain, error) {
	if observePaneLifecycle != "drain" {
		return qualificationDrain{}, nil
	}
	auth := fixtureArgValue(argv, "--auth-file")
	if auth == "" {
		return qualificationDrain{}, nil
	}
	namespace := filepath.Dir(filepath.Dir(filepath.Dir(auth)))
	_, generation, ok := strings.Cut(filepath.Base(namespace), "provider-zcode-security-")
	if !ok || len(generation) != 32 {
		return qualificationDrain{}, fmt.Errorf("unexpected rejected namespace: %q", namespace)
	}
	if len(argv) < 3 || argv[1] != "__mulgae_paneexec_v1" {
		return qualificationDrain{}, errors.New("missing pane launch environment authority")
	}
	raw, err := os.ReadFile(argv[2])
	if err != nil {
		return qualificationDrain{}, err
	}
	var environment struct {
		Entries []struct {
			Name, Value string
		}
	}
	if err := json.Unmarshal(raw, &environment); err != nil {
		return qualificationDrain{}, err
	}
	var runtime string
	for _, entry := range environment.Entries {
		if entry.Name == "TMPDIR" && filepath.Base(entry.Value) == generation[:16] {
			runtime = entry.Value
			break
		}
	}
	if runtime == "" {
		return qualificationDrain{}, errors.New("missing generation-bound ZCode TMPDIR")
	}
	socket := filepath.Join(runtime, "fixture.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return qualificationDrain{}, fmt.Errorf("create rejected namespace socket witness: %w", err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		return qualificationDrain{}, err
	}
	return qualificationDrain{NamespaceRoot: namespace, RuntimeRoot: runtime, Socket: socket}, nil
}

func (d *daemon) observeQualificationDrainBeforeLaunch(argv []string) error {
	if observePaneLifecycle != "drain" || fixtureArgValue(argv, "--tools") != "read_file,grep,list_dir,Write" {
		return nil
	}
	d.mu.Lock()
	witness := d.qualificationDrain
	d.mu.Unlock()
	if !witness.paneRemoved || witness.PID <= 0 || !errors.Is(unix.Kill(-witness.PID, 0), unix.ESRCH) {
		return fmt.Errorf("peer review reached dispatch while rejected pane %q was still owned", witness.Pane)
	}
	for _, path := range []string{witness.Socket, witness.RuntimeRoot, witness.NamespaceRoot} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("peer review reached dispatch before rejected path drained: %q: %v", path, err)
		}
	}
	proof, err := json.Marshal(map[string]any{
		"pane_event": "qualification_drained_before_review",
		"namespace":  filepath.Base(witness.NamespaceRoot),
		"drain":      witness,
	})
	if err != nil {
		return err
	}
	return relayObservation(proof)
}

func reportQualificationWitnessError(err error) error {
	proof, marshalErr := json.Marshal(map[string]string{"pane_event": "qualification_drain_witness_error", "namespace": err.Error()})
	if marshalErr == nil {
		return errors.Join(err, relayObservation(proof))
	}
	return errors.Join(err, marshalErr)
}
