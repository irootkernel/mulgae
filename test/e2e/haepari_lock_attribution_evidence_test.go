//go:build darwin && arm64 && haepari_evidence

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irootkernel/mulgae/internal/adapters/haepari"
	"github.com/irootkernel/mulgae/internal/adapters/herdr"
	"github.com/irootkernel/mulgae/internal/app/reviewrun"
	"github.com/irootkernel/mulgae/internal/artifactwire"
	"github.com/irootkernel/mulgae/internal/domain"
	"github.com/irootkernel/mulgae/internal/ports"
)

const (
	evidenceHaepariV012SHA256     = "cfd557f6182adcc11bba7e1f132b934aa22363c0c3b37f81937d323a68db4cc5"
	evidenceHaepariV011QualSHA256 = "c63794dff088d05e6236d45a42a69ba70cd1b461b315b56a1ad36d7a9bd727d1"
	evidencePriorMulgaeSHA256     = "56f63b4a2ff38741e0ce87f1e43ffa525172d5476465c4f05a884b17ed21adec"
)

type recordedHaepariExchange struct {
	Method     string
	RequestURI string
	ReqBody    []byte
	StatusCode int
	RespBody   []byte
}

type haepariRecordingProxy struct {
	Home string

	mu  sync.Mutex
	log []recordedHaepariExchange
}

type lockedEvidenceBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedEvidenceBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedEvidenceBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

// evidenceMCPClient drives `mulgae mcp` while preserving every raw JSON-RPC
// response frame and capturing the complete MCP server stdout and stderr streams.
type evidenceMCPClient struct {
	cmd      *exec.Cmd
	input    io.WriteCloser
	output   *bufio.Reader
	stdout   *lockedEvidenceBuffer
	stderr   *lockedEvidenceBuffer
	id       int
	closedMu sync.Mutex
	closed   bool
}

func startEvidenceMCP(t *testing.T, ctx context.Context, binary, project string, environment []string) *evidenceMCPClient {
	t.Helper()
	cmd := exec.CommandContext(ctx, binary, "mcp", "--project-root", project)
	cmd.Dir, cmd.Env = canonicalTestTempDir(t), environment
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := &lockedEvidenceBuffer{}
	stderr := &lockedEvidenceBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	client := &evidenceMCPClient{
		cmd:    cmd,
		input:  input,
		output: bufio.NewReader(io.TeeReader(output, stdout)),
		stdout: stdout,
		stderr: stderr,
	}
	t.Cleanup(func() {
		_, _ = client.closeAndWait(t)
	})
	if _, _, err := client.rpcRaw("initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "haepari-attribution-evidence", "version": "1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(input, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		t.Fatal(err)
	}
	return client
}

func (c *evidenceMCPClient) closeAndWait(t *testing.T) ([]byte, []byte) {
	t.Helper()
	c.closedMu.Lock()
	if c.closed {
		c.closedMu.Unlock()
		return c.stdout.Bytes(), c.stderr.Bytes()
	}
	c.closed = true
	c.closedMu.Unlock()
	_ = c.input.Close()
	// Drain any trailing stdout frames/notifications to EOF so c.stdout holds
	// the complete MCP stdout stream (initialize, notifications, and responses).
	_, _ = io.Copy(io.Discard, c.output)
	if err := c.cmd.Wait(); err != nil {
		t.Errorf("MCP server exit: %v / stderr=%q", err, string(c.stderr.Bytes()))
	}
	return c.stdout.Bytes(), c.stderr.Bytes()
}

func (c *evidenceMCPClient) rpcRaw(method string, params any) (json.RawMessage, []byte, error) {
	c.id++
	rawReq, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if err != nil {
		return nil, nil, err
	}
	if _, err := fmt.Fprintln(c.input, string(rawReq)); err != nil {
		return nil, nil, err
	}
	for {
		line, err := c.output.ReadBytes('\n')
		if err != nil {
			return nil, nil, err
		}
		var frame struct {
			ID     *int            `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(line, &frame); err != nil {
			return nil, line, err
		}
		if frame.ID == nil {
			// Skip server-initiated JSON-RPC notifications (e.g. progress),
			// while ensuring they never leak sentinels if inspected later.
			continue
		}
		if *frame.ID != c.id || len(frame.Error) != 0 {
			return nil, line, fmt.Errorf("unexpected MCP response: %s", line)
		}
		return frame.Result, line, nil
	}
}

func (c *evidenceMCPClient) toolRaw(name string, arguments any) (map[string]any, []byte, error) {
	resultRaw, frameRaw, err := c.rpcRaw("tools/call", map[string]any{"name": name, "arguments": arguments})
	if err != nil {
		return nil, frameRaw, err
	}
	var result struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(resultRaw, &result); err != nil {
		return nil, frameRaw, err
	}
	return result.Structured, frameRaw, nil
}

func startHaepariRecordingProxy(t *testing.T, upstreamSocket string) *haepariRecordingProxy {
	t.Helper()
	home := newShortIsolatedHaepariHome(t, "mhp.")
	sockPath := filepath.Join(home, "control.sock")
	if len([]byte(sockPath)) > 103 {
		t.Fatalf("proxy socket path exceeds 103 bytes: %d (%s)", len([]byte(sockPath)), sockPath)
	}
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen proxy unix socket: %v", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = listener.Close()
		t.Fatalf("chmod proxy socket: %v", err)
	}
	upstreamClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", upstreamSocket)
			},
			DisableKeepAlives: true,
		},
	}
	proxy := &haepariRecordingProxy{Home: home}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Record every inbound request at handler entry so even failed or
			// interrupted upstream exchanges remain visible in proxy.snapshot().
			proxy.mu.Lock()
			entryIdx := len(proxy.log)
			proxy.log = append(proxy.log, recordedHaepariExchange{
				Method:     r.Method,
				RequestURI: r.URL.RequestURI(),
			})
			proxy.mu.Unlock()
			reqBody, readErr := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if readErr != nil {
				http.Error(w, "read request body failed", http.StatusBadRequest)
				return
			}
			proxy.mu.Lock()
			proxy.log[entryIdx].ReqBody = append([]byte(nil), reqBody...)
			proxy.mu.Unlock()
			upReq, err := http.NewRequestWithContext(r.Context(), r.Method, "http://haepari.local"+r.URL.RequestURI(), bytes.NewReader(reqBody))
			if err != nil {
				http.Error(w, "build upstream request failed", http.StatusInternalServerError)
				return
			}
			for key, values := range r.Header {
				for _, value := range values {
					upReq.Header.Add(key, value)
				}
			}
			resp, err := upstreamClient.Do(upReq)
			if err != nil {
				http.Error(w, "upstream dial failed: "+err.Error(), http.StatusBadGateway)
				return
			}
			respBody, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				http.Error(w, "read upstream response failed", http.StatusBadGateway)
				return
			}
			proxy.mu.Lock()
			proxy.log[entryIdx].StatusCode = resp.StatusCode
			proxy.log[entryIdx].RespBody = append([]byte(nil), respBody...)
			proxy.mu.Unlock()
			for key, values := range resp.Header {
				if strings.EqualFold(key, "Content-Length") || strings.EqualFold(key, "Transfer-Encoding") {
					continue
				}
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(respBody)
		}),
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		_ = listener.Close()
	})
	return proxy
}

func (p *haepariRecordingProxy) snapshot() []recordedHaepariExchange {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]recordedHaepariExchange, len(p.log))
	copy(out, p.log)
	return out
}

func (p *haepariRecordingProxy) findAcquireByRequestKey(requestKey string) (recordedHaepariExchange, bool) {
	for _, ex := range p.snapshot() {
		if ex.Method != http.MethodPost || ex.RequestURI != "/v1/locks/acquire" {
			continue
		}
		var payload struct {
			RequestKey string `json:"request_key"`
		}
		if json.Unmarshal(ex.ReqBody, &payload) == nil && payload.RequestKey == requestKey {
			return ex, true
		}
	}
	return recordedHaepariExchange{}, false
}

func (p *haepariRecordingProxy) assertNoContextRefsInLockReplies(t *testing.T) {
	t.Helper()
	checked := 0
	for _, ex := range p.snapshot() {
		if ex.StatusCode != http.StatusOK {
			continue
		}
		isLockReply := ex.RequestURI == "/v1/locks/acquire" ||
			strings.HasPrefix(ex.RequestURI, "/v1/locks/requests/") ||
			strings.HasPrefix(ex.RequestURI, "/v1/locks/grants/")
		if !isLockReply {
			continue
		}
		var env struct {
			OK   bool `json:"ok"`
			Data struct {
				Current map[string]json.RawMessage `json:"current"`
			} `json:"data"`
		}
		if err := json.Unmarshal(ex.RespBody, &env); err != nil {
			t.Fatalf("decode LockReply (%s %s): %v (%s)", ex.Method, ex.RequestURI, err, ex.RespBody)
		}
		if !env.OK {
			continue
		}
		checked++
		if _, has := env.Data.Current["context_refs"]; has {
			t.Fatalf("LockReply.current leaked context_refs on %s %s: %s", ex.Method, ex.RequestURI, ex.RespBody)
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one LockReply exchange to inspect")
	}
	t.Logf("[evidence] verified %d real Haepari LockReply.current responses omit context_refs", checked)
}

func newShortIsolatedHaepariHome(t *testing.T, prefix string) string {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	home, err = filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	if sockLen := len([]byte(filepath.Join(home, "control.sock"))); sockLen > 103 {
		t.Fatalf("isolated control.sock exceeds 103 bytes: %d (%s)", sockLen, home)
	}
	identity, err := os.Stat(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current, err := os.Stat(home)
		if err != nil || !os.SameFile(current, identity) {
			t.Error("controller root changed; cleanup refused")
			return
		}
		if err := os.RemoveAll(home); err != nil {
			t.Error(err)
		}
	})
	return home
}

func verifyEvidenceBinary(t *testing.T, envName, wantSHA256 string) string {
	t.Helper()
	path := os.Getenv(envName)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		t.Fatalf("%s must name an absolute clean executable path, got %q", envName, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (%s): %v", envName, path, err)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if wantSHA256 != "" && got != wantSHA256 {
		t.Fatalf("%s SHA-256 = %s, want %s", envName, got, wantSHA256)
	}
	t.Logf("[evidence] %s = %s (sha256 %s)", envName, path, got)
	return path
}

func haepariUnixRequest(t testing.TB, ctx context.Context, socketPath, method, requestURI string, body []byte) (int, []byte) {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", socketPath)
			},
			DisableKeepAlives: true,
		},
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://haepari.local"+requestURI, reader)
	if err != nil {
		t.Fatalf("new unix request %s %s: %v", method, requestURI, err)
	}
	req.Header.Set("X-Haepari-Protocol", ports.HaepariProtocolID)
	req.Header.Set("X-Haepari-Protocol-Min", "1")
	req.Header.Set("X-Haepari-Protocol-Max", "1")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unix request %s %s: %v", method, requestURI, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, requestURI, err)
	}
	return resp.StatusCode, raw
}

func startIsolatedRealHaepari(t *testing.T, ctx context.Context, haepariBin, prefix string) (string, string, []string) {
	t.Helper()
	home := newShortIsolatedHaepariHome(t, prefix)
	env := []string{
		"PATH=" + filepath.Dir(haepariBin) + ":/usr/bin:/bin",
		"HAEPARI_HOME=" + home,
		"HOME=" + canonicalTestTempDir(t),
		"TMPDIR=" + canonicalTestTempDir(t),
	}
	vmStartController(t, ctx, haepariBin, home, env)
	resource := filepath.Join(home, "review-resource.json")
	if err := os.WriteFile(resource, []byte(`{"schema":"haepari.resource/v1","id":"mulgae-review","kind":"lock","capacity":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, haepariBin, "resource", "register", "--file", resource, "--json")
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("haepari resource register: %v (%s)", err, out)
	}
	sockPath := filepath.Join(home, "control.sock")
	t.Logf("[evidence] isolated real haepari ready at %s (%d bytes)", sockPath, len([]byte(sockPath)))
	return home, sockPath, env
}

func evidenceReadRunsListProjectRef(t *testing.T, binary, project string) string {
	t.Helper()
	res := runMulgaeBinaryWithEnv(t, binary, project, runsPathOnly, "runs", "list", "--output", "json")
	if res.exitCode != 0 {
		t.Fatalf("runs list failed: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	var env struct {
		Result struct {
			ProjectRef *string `json:"project_ref"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res.stdout, &env); err != nil || env.Result.ProjectRef == nil {
		t.Fatalf("decode runs list project_ref: err=%v out=%s", err, res.stdout)
	}
	return *env.Result.ProjectRef
}

func evidenceParseReviewEnvelope(t *testing.T, res binaryResult) (sessionID, runID string) {
	t.Helper()
	var env struct {
		Result struct {
			SessionID string `json:"session_id"`
			RunID     string `json:"run_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res.stdout, &env); err != nil || env.Result.SessionID == "" || env.Result.RunID == "" {
		t.Fatalf("decode review envelope: err=%v out=%s", err, res.stdout)
	}
	return env.Result.SessionID, env.Result.RunID
}

func evidenceReadIntentV4(t *testing.T, project, sessionID, runID string) artifactwire.HaepariLockIntentWireV4 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(project, ".mulgae", artifactwire.DiagnosticHaepariLockIntentPath(sessionID, runID)))
	if err != nil {
		t.Fatalf("read intent: %v", err)
	}
	var intent artifactwire.HaepariLockIntentWireV4
	if err := json.Unmarshal(raw, &intent); err != nil {
		t.Fatalf("decode intent v4: %v (%s)", err, raw)
	}
	return intent
}

type evidenceMemIntentStore struct {
	mu        sync.Mutex
	hasRecord bool
	record    ports.ReviewLockRecord
}

func (s *evidenceMemIntentStore) LoadIntent(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID) (ports.ReviewLockRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.record, s.hasRecord, nil
}

func (s *evidenceMemIntentStore) PersistIntent(_ context.Context, _ ports.AnchoredRoot, record ports.ReviewLockRecord) (ports.ReviewLockRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasRecord {
		return ports.ReviewLockRecord{}, errors.New("intent already exists")
	}
	if err := record.Validate(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	s.hasRecord = true
	s.record = record
	return record, nil
}

func (s *evidenceMemIntentStore) UpdateObservation(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID, reply ports.ReviewLockReply, updatedAt time.Time) (ports.ReviewLockRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasRecord {
		return ports.ReviewLockRecord{}, errors.New("intent absent")
	}
	updated := s.record
	r := reply.Receipt
	cur := reply.Current
	updated.ObservedReceipt = &r
	updated.ObservedRequest = &cur
	updated.UpdatedAt = updatedAt
	if err := updated.Validate(); err != nil {
		return ports.ReviewLockRecord{}, err
	}
	s.record = updated
	return updated, nil
}

func (s *evidenceMemIntentStore) UpdateLocalDrain(_ context.Context, _ ports.AnchoredRoot, _ domain.SessionID, _ domain.RunID, state ports.ReviewLocalDrainState, updatedAt time.Time) (ports.ReviewLockRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasRecord || !state.Valid() {
		return ports.ReviewLockRecord{}, errors.New("invalid local drain update")
	}
	s.record.LocalDrainState = state
	s.record.UpdatedAt = updatedAt
	return s.record, s.record.Validate()
}

type evidenceRealClock struct{}

func (evidenceRealClock) Now() time.Time { return time.Now().UTC() }

// TestHaepariLockAttributionV012Evidence qualifies the built candidate Mulgae
// binary against an isolated official Haepari v0.1.2 controller (advertising
// attribution/v1) across CLI, foreground MCP, asynchronous MCP, replay
// truncation behavior, and R4-01 prior-release borrower compatibility.
func TestHaepariLockAttributionV012Evidence(t *testing.T) {
	haepariV012 := verifyEvidenceBinary(t, "MULGAE_EVIDENCE_HAEPARI_V012", evidenceHaepariV012SHA256)
	priorMulgae := verifyEvidenceBinary(t, "MULGAE_EVIDENCE_PRIOR_MULGAE", evidencePriorMulgaeSHA256)

	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	rawCand, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	candSum := sha256.Sum256(rawCand)
	t.Logf("[evidence] candidate mulgae %s sha256 %s", binary, hex.EncodeToString(candSum[:]))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)

	_, sockPath, _ := startIsolatedRealHaepari(t, ctx, haepariV012, "mh12.")

	// Verify /v1/hello advertises attribution/v1 and advisory-lock/v1.
	helloStatus, helloBody := haepariUnixRequest(t, ctx, sockPath, http.MethodGet, "/v1/hello", nil)
	if helloStatus != http.StatusOK {
		t.Fatalf("v0.1.2 /v1/hello status=%d body=%s", helloStatus, helloBody)
	}
	var helloDoc struct {
		OK   bool `json:"ok"`
		Data struct {
			InstallationID string   `json:"installation_id"`
			Capabilities   []string `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(helloBody, &helloDoc); err != nil || !helloDoc.OK {
		t.Fatalf("decode v0.1.2 /v1/hello: err=%v body=%s", err, helloBody)
	}
	if !slices.Contains(helloDoc.Data.Capabilities, ports.HaepariCapabilityAttributionV1) ||
		!slices.Contains(helloDoc.Data.Capabilities, ports.HaepariCapabilityAdvisoryLockV1) {
		t.Fatalf("v0.1.2 /v1/hello missing expected capabilities: %v", helloDoc.Data.Capabilities)
	}
	t.Logf("[evidence] haepari v0.1.2 hello installation=%s capabilities=%v", helloDoc.Data.InstallationID, helloDoc.Data.Capabilities)

	proxy := startHaepariRecordingProxy(t, sockPath)

	native := integrationNativeHome(t, binary)
	providers := canonicalTestTempDir(t)
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	providerLog := filepath.Join(canonicalTestTempDir(t), "provider-v012.jsonl")
	buildFakeZCodeWithReport(t, source, node, launcher, providerLog, "success", "", contextRefsReport)
	reviewEnv := isolatedMulgaeEnvWithController(t, native, providers, proxy.Home)

	project := filepath.Join(canonicalTestTempDir(t), "project-v012")
	initializeReviewGitRepository(t, project)
	commitReviewTarget(t, project)
	initializeOfflineProvidersForRoles(t, binary, project, reviewEnv, "zcode", "logic", bundle)
	projectRef := evidenceReadRunsListProjectRef(t, binary, project)
	t.Logf("[evidence] project_ref=%s", projectRef)

	assertWireContextRefs := func(label, runID string, want []string) {
		t.Helper()
		ex, ok := proxy.findAcquireByRequestKey("mulgae-" + runID)
		if !ok {
			t.Fatalf("%s: no POST /v1/locks/acquire recorded for mulgae-%s", label, runID)
		}
		if ex.StatusCode != http.StatusOK {
			t.Fatalf("%s: acquire status=%d body=%s", label, ex.StatusCode, ex.RespBody)
		}
		var reqObj struct {
			ContextRefs []string `json:"context_refs"`
		}
		if err := json.Unmarshal(ex.ReqBody, &reqObj); err != nil {
			t.Fatalf("%s: decode acquire req body: %v", label, err)
		}
		if !slices.Equal(reqObj.ContextRefs, want) {
			t.Fatalf("%s: wire context_refs = %v, want %v", label, reqObj.ContextRefs, want)
		}
		t.Logf("[evidence] %s: wire context_refs verified (%d refs, matches runs list project_ref)", label, len(reqObj.ContextRefs))
	}

	assertObserverLocksPage := func(tb testing.TB, label, wantRequestKey string, wantRefs []string) {
		tb.Helper()
		// Opted-in GET /v1/locks?lock=mulgae-review&attribution=1
		attrStatus, attrBody := haepariUnixRequest(tb, ctx, sockPath, http.MethodGet, "/v1/locks?lock=mulgae-review&attribution=1", nil)
		if attrStatus != http.StatusOK {
			tb.Fatalf("%s: GET /v1/locks?attribution=1 status=%d body=%s", label, attrStatus, attrBody)
		}
		var attrList struct {
			OK   bool `json:"ok"`
			Data struct {
				Requests []struct {
					RequestKey  string   `json:"request_key"`
					State       string   `json:"state"`
					ContextRefs []string `json:"context_refs"`
				} `json:"requests"`
			} `json:"data"`
		}
		if err := json.Unmarshal(attrBody, &attrList); err != nil || !attrList.OK {
			tb.Fatalf("%s: decode attribution=1 locks list: err=%v body=%s", label, err, attrBody)
		}
		found := false
		for _, row := range attrList.Data.Requests {
			if row.RequestKey == wantRequestKey {
				found = true
				if !slices.Equal(row.ContextRefs, wantRefs) {
					tb.Fatalf("%s: GET /v1/locks?attribution=1 row %s context_refs = %v, want %v", label, wantRequestKey, row.ContextRefs, wantRefs)
				}
				tb.Logf("[evidence] %s: GET /v1/locks?lock=mulgae-review&attribution=1 verified row %s state=%s (%d refs)", label, wantRequestKey, row.State, len(row.ContextRefs))
				break
			}
		}
		if !found {
			tb.Fatalf("%s: request_key %s not found in GET /v1/locks?attribution=1: %s", label, wantRequestKey, attrBody)
		}

		// Unopted GET /v1/locks?lock=mulgae-review must omit context_refs on every row.
		legStatus, legBody := haepariUnixRequest(tb, ctx, sockPath, http.MethodGet, "/v1/locks?lock=mulgae-review", nil)
		if legStatus != http.StatusOK {
			tb.Fatalf("%s: unopted GET /v1/locks status=%d body=%s", label, legStatus, legBody)
		}
		var legList struct {
			OK   bool `json:"ok"`
			Data struct {
				Requests []map[string]json.RawMessage `json:"requests"`
			} `json:"data"`
		}
		if err := json.Unmarshal(legBody, &legList); err != nil || !legList.OK {
			tb.Fatalf("%s: decode unopted locks list: err=%v body=%s", label, err, legBody)
		}
		for i, row := range legList.Data.Requests {
			if _, has := row["context_refs"]; has {
				tb.Fatalf("%s: unopted GET /v1/locks leaked context_refs on row %d: %s", label, i, legBody)
			}
		}
		tb.Logf("[evidence] %s: unopted GET /v1/locks?lock=mulgae-review verified legacy shape (%d rows, 0 context_refs keys)", label, len(legList.Data.Requests))
	}

	// 1. CLI (0-dropped, 14 explicit refs -> fills 16 slots, 0 stderr).
	fourteen := contextRefsSequence("v012cli", 14)
	res14 := runMulgaeBinaryWithEnv(t, binary, project, reviewEnv, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, contextRefsFlags(fourteen)...)...)
	if res14.exitCode != 0 || len(res14.stderr) != 0 {
		t.Fatalf("v0.1.2 CLI 14-refs: exit=%d stderr=%q stdout=%s", res14.exitCode, res14.stderr, res14.stdout)
	}
	scanSentinels(t, "v0.1.2-cli-14", res14.stdout, res14.stderr)
	sess14, run14 := evidenceParseReviewEnvelope(t, res14)
	want16 := append([]string{projectRef, "aq:mulgae:run:" + run14}, fourteen...)
	assertWireContextRefs("v0.1.2 CLI 14-refs", run14, want16)
	intent14 := evidenceReadIntentV4(t, project, sess14, run14)
	if !intent14.SendAttribution || !slices.Equal(intent14.ContextRefs, want16) {
		t.Fatalf("v0.1.2 CLI 14-refs intent mismatch: %+v", intent14)
	}

	// 2. CLI truncation (>16 candidates: 14 explicit + 2 ambient -> drops 2, single stderr warning, zero sentinel leakage).
	ambient2 := []any{"aq:" + contextRefsSentinel + ":v012amb:15", "aq:" + contextRefsSentinel + ":v012amb:16"}
	env16 := withAmbient(reviewEnv, ambientDocument(ambient2))
	res16 := runMulgaeBinaryWithEnv(t, binary, project, env16, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, contextRefsFlags(fourteen)...)...)
	wantWarn := "mulgae: warning: haepari lock attribution truncated; dropped 2\n"
	if res16.exitCode != 0 || string(res16.stderr) != wantWarn {
		t.Fatalf("v0.1.2 CLI 16-refs truncation: exit=%d stderr=%q want %q", res16.exitCode, res16.stderr, wantWarn)
	}
	scanSentinels(t, "v0.1.2-cli-16-truncated", res16.stdout, res16.stderr)
	_, run16 := evidenceParseReviewEnvelope(t, res16)
	wantTrunc16 := append([]string{projectRef, "aq:mulgae:run:" + run16}, fourteen...)
	assertWireContextRefs("v0.1.2 CLI 16-refs truncated", run16, wantTrunc16)
	for _, args := range [][]string{
		{"status", "--run", run16, "--output", "json"},
		{"status", "--run", run16, "--output", "human"},
		{"inspect", "--run", run16, "--output", "json"},
		{"runs", "list", "--output", "json"},
	} {
		r := runMulgaeBinaryWithEnv(t, binary, project, runsPathOnly, args...)
		if r.exitCode != 0 {
			t.Fatalf("public %v failed: exit=%d stderr=%s", args, r.exitCode, r.stderr)
		}
		scanSentinels(t, fmt.Sprintf("v0.1.2-public-%v", args), r.stdout, r.stderr)
	}

	// 3. Real-controller coordinator replay check: >16 candidates warns ONCE on admission and ZERO on replay.
	t.Run("replay_truncation_once_on_admission_zero_on_replay", func(t *testing.T) {
		replayClient := haepari.NewClient(haepari.Config{RawHome: proxy.Home})
		memStore := &evidenceMemIntentStore{}
		coord, err := reviewrun.NewReviewCoordinator(memStore, replayClient, evidenceRealClock{}, "", false)
		if err != nil {
			t.Fatal(err)
		}
		var warnBuf bytes.Buffer
		coord.SetWarningWriter(&warnBuf)

		root, err := ports.NewAnchoredRoot(project)
		if err != nil {
			t.Fatal(err)
		}
		rSess, err := domain.ParseSessionID("s_019f596a-cf80-7c67-b265-f37053d51cc1")
		if err != nil {
			t.Fatal(err)
		}
		rRun, err := domain.ParseRunID("r_019f596a-cfe4-7c9c-b82e-7149158243b1")
		if err != nil {
			t.Fatal(err)
		}
		pRef, err := domain.ParseContextRef(projectRef)
		if err != nil {
			t.Fatal(err)
		}
		sixteenCaller := append(slices.Clone(fourteen), "aq:"+contextRefsSentinel+":rep:15", "aq:"+contextRefsSentinel+":rep:16")
		callerRefs, err := domain.ParseContextRefs(sixteenCaller)
		if err != nil {
			t.Fatal(err)
		}
		req := reviewrun.ReviewAcquireRequest{
			Root:        root,
			SessionID:   rSess,
			RunID:       rRun,
			ProjectRef:  pRef,
			ContextRefs: callerRefs,
		}
		first, err := coord.AcquireOrReplay(ctx, req)
		if err != nil {
			t.Fatalf("initial AcquireOrReplay against real v0.1.2: %v", err)
		}
		defer func() {
			if first.Reply.Current.GrantID != "" {
				_, _ = replayClient.Release(context.Background(), first.Reply.Current.GrantID)
			}
		}()
		if first.ReplayedIntent || first.Reply.Current.State != ports.ReviewLockStateGranted {
			t.Fatalf("unexpected initial acquire outcome: replayed=%v state=%s", first.ReplayedIntent, first.Reply.Current.State)
		}
		if warnBuf.String() != wantWarn {
			t.Fatalf("initial admission warning = %q, want %q", warnBuf.String(), wantWarn)
		}
		scanSentinels(t, "v0.1.2-replay-warn-initial", warnBuf.Bytes())

		wantReplayWire := append([]string{projectRef, "aq:mulgae:run:" + rRun.String()}, fourteen...)
		assertObserverLocksPage(t, "v0.1.2 active replay grant", "mulgae-"+rRun.String(), wantReplayWire)

		// Replay exact persisted intent against real Haepari v0.1.2 -> 0 additional warnings, same request/grant.
		warnBeforeReplay := warnBuf.String()
		replayed, err := coord.AcquireOrReplay(ctx, req)
		if err != nil {
			t.Fatalf("replayed AcquireOrReplay against real v0.1.2: %v", err)
		}
		if !replayed.ReplayedIntent ||
			replayed.Reply.Current.RequestID != first.Reply.Current.RequestID ||
			replayed.Reply.Current.GrantID != first.Reply.Current.GrantID {
			t.Fatalf("replay mismatch: replayed=%v first=%+v second=%+v", replayed.ReplayedIntent, first.Reply.Current, replayed.Reply.Current)
		}
		if warnBuf.String() != warnBeforeReplay {
			t.Fatalf("replay emitted extra warning: got %q, want %q", warnBuf.String(), warnBeforeReplay)
		}
		if _, err := replayClient.Release(ctx, first.Reply.Current.GrantID); err != nil {
			t.Fatalf("release replay grant: %v", err)
		}
		t.Logf("[evidence] real v0.1.2 replay verified: warning once on admission, 0 on replay, first-writer-wins request_id=%s", first.Reply.Current.RequestID)
	})

	// 4. Foreground MCP (run_review) and Asynchronous MCP (start_review / await_review) against real Haepari v0.1.2.
	mcpClient := startEvidenceMCP(t, ctx, binary, project, reviewEnv)
	fgRef := "aq:" + contextRefsSentinel + ":v012mcpfg:1"
	fgRes, fgFrame, err := mcpClient.toolRaw("run_review", map[string]any{
		"target":       map[string]any{"kind": "head"},
		"roles":        []string{"logic"},
		"context_refs": []string{fgRef},
	})
	if err != nil || fgRes["outcome"] != "success" {
		t.Fatalf("v0.1.2 MCP run_review: %v / %v", fgRes, err)
	}
	scanSentinels(t, "v0.1.2-mcp-fg-raw-frame", fgFrame, mcpClient.stderr.Bytes())
	fgRunID := fgRes["data"].(map[string]any)["run_id"].(string)
	assertWireContextRefs("v0.1.2 MCP run_review", fgRunID, []string{projectRef, "aq:mulgae:run:" + fgRunID, fgRef})

	asyncRef := "aq:" + contextRefsSentinel + ":v012mcpasync:1"
	asyncStart, asyncStartFrame, err := mcpClient.toolRaw("start_review", map[string]any{
		"target":       map[string]any{"kind": "head"},
		"roles":        []string{"logic"},
		"context_refs": []string{asyncRef},
	})
	if err != nil || asyncStart["outcome"] != "success" {
		t.Fatalf("v0.1.2 MCP start_review: %v / %v", asyncStart, err)
	}
	scanSentinels(t, "v0.1.2-mcp-start-raw-frame", asyncStartFrame, mcpClient.stderr.Bytes())
	invID := asyncStart["data"].(map[string]any)["invocation_id"].(string)
	asyncDone, asyncDoneFrame, err := mcpClient.toolRaw("await_review", map[string]any{"invocation_id": invID})
	if err != nil || asyncDone["outcome"] != "success" {
		t.Fatalf("v0.1.2 MCP await_review: %v / %v", asyncDone, err)
	}
	v012MCPStdout, v012MCPSterr := mcpClient.closeAndWait(t)
	scanSentinels(t, "v0.1.2-mcp-full-stdout-and-stderr", asyncDoneFrame, v012MCPStdout, v012MCPSterr)
	if strings.Contains(string(v012MCPStdout), "haepari lock attribution truncated") || len(v012MCPSterr) != 0 {
		t.Fatalf("v0.1.2 MCP unexpected truncation warning or stderr (0 dropped refs): stderr=%q", string(v012MCPSterr))
	}
	asyncRunID := asyncDone["data"].(map[string]any)["run_id"].(string)
	assertWireContextRefs("v0.1.2 MCP start_review/await_review", asyncRunID, []string{projectRef, "aq:mulgae:run:" + asyncRunID, asyncRef})

	// 5. R4-01 prior-release borrower check against real Haepari v0.1.2 with a mixed attributed + unattributed lock page.
	t.Run("r4_01_prior_release_borrower_mixed_page", func(t *testing.T) {
		// Hold the parent inside its fake provider execution step (wait_review)
		// so Haepari lock renewals continue normally while the legacy waiter
		// queues and the e29db95 borrower runs.
		holderBarrier := canonicalTestTempDir(t)
		clearProviderBarrier(t, holderBarrier)
		holderProviders := canonicalTestTempDir(t)
		hBundle, hNode, hLauncher := fakeZCodeAppPaths(holderProviders)
		holderLog := filepath.Join(canonicalTestTempDir(t), "r401-holder.jsonl")
		buildFakeZCodeWithReport(t, source, hNode, hLauncher, holderLog, "wait_review", holderBarrier, contextRefsReport)
		holderEnv := isolatedMulgaeEnvWithController(t, native, holderProviders, proxy.Home)

		holderProject := filepath.Join(canonicalTestTempDir(t), "r401-holder-project")
		initializeReviewGitRepository(t, holderProject)
		commitReviewTarget(t, holderProject)
		initializeOfflineProvidersForRoles(t, binary, holderProject, holderEnv, "zcode", "logic", hBundle)
		holderProjectRef := evidenceReadRunsListProjectRef(t, binary, holderProject)

		// Prepare the separate isolated Git project for pre-EPIC-022 mulgae-epic021/mulgae before acquiring the parent lock.
		borrowProviders := canonicalTestTempDir(t)
		pBundle, pNode, pLauncher := fakeZCodeAppPaths(borrowProviders)
		buildFakeZCodeWithReport(t, source, pNode, pLauncher, filepath.Join(canonicalTestTempDir(t), "r401-borrower.jsonl"), "success", "", contextRefsReport)
		borrowProject := filepath.Join(canonicalTestTempDir(t), "r401-borrower-project")
		initializeReviewGitRepository(t, borrowProject)
		commitReviewTarget(t, borrowProject)
		// Use a dedicated recording proxy for the pre-EPIC-022 borrower pointed
		// at the exact same real Haepari v0.1.2 controller so holder renewals
		// stay isolated on proxy while every borrower HTTP call is strictly checked.
		borrowProxy := startHaepariRecordingProxy(t, sockPath)
		priorBaseEnv := []string{
			"HAEPARI_HOME=" + borrowProxy.Home,
			"HOME=" + canonicalTestTempDir(t),
			"TMPDIR=" + canonicalTestTempDir(t),
			"XDG_CACHE_HOME=" + canonicalTestTempDir(t),
			"XDG_CONFIG_HOME=" + canonicalTestTempDir(t),
			"PATH=" + filepath.Join(borrowProviders, "bin") + ":" + borrowProviders + ":/usr/bin:/bin",
			herdr.EnvHerdrZCodeBin + "=" + pNode,
			herdr.EnvHerdrCoreBin + "=" + pLauncher,
			"NO_PROXY=*",
			"GOPROXY=off",
			"GOSUMDB=off",
		}
		initializeOfflineProvidersForRoles(t, priorMulgae, borrowProject, priorBaseEnv, "zcode", "logic", pBundle)

		holderRef := "aq:" + contextRefsSentinel + ":r401holder:1"
		holderProc := startMulgaeBinaryWithEnv(t, ctx, binary, holderProject, holderEnv, "review", "--head", "--roles", "logic", "--context-ref", holderRef, "--output", "json")
		holderStopped := false
		defer func() {
			if !holderStopped && holderProc.command.Process != nil {
				_ = holderProc.command.Process.Signal(os.Interrupt)
				_ = waitMulgaeBinary(t, holderProc)
			}
		}()
		waitForBarrier(t, holderBarrier)

		// Enqueue an unattributed legacy 4-field request directly on real Haepari v0.1.2 so locks.list mixes attributed + unattributed rows.
		legacyKey := "mulgae-r_019f596a-cfe4-7c9c-b82e-714915824399"
		legacyBody := []byte(fmt.Sprintf(`{"lock_id":"mulgae-review","request_key":%q,"holder":"mulgae:s_019f596a-cf80-7c67-b265-f37053d51c99:r_019f596a-cfe4-7c9c-b82e-714915824399"}`, legacyKey))
		legAcqStatus, legAcqResp := haepariUnixRequest(t, ctx, sockPath, http.MethodPost, "/v1/locks/acquire", legacyBody)
		if legAcqStatus != http.StatusOK {
			t.Fatalf("enqueue unattributed waiter: status=%d body=%s", legAcqStatus, legAcqResp)
		}
		var legAcqDoc struct {
			OK   bool `json:"ok"`
			Data struct {
				Current struct {
					RequestID string `json:"request_id"`
					State     string `json:"state"`
				} `json:"current"`
			} `json:"data"`
		}
		if err := json.Unmarshal(legAcqResp, &legAcqDoc); err != nil || !legAcqDoc.OK || legAcqDoc.Data.Current.State != "queued" {
			t.Fatalf("expected queued unattributed waiter, got err=%v body=%s", err, legAcqResp)
		}
		legacyReqID := legAcqDoc.Data.Current.RequestID
		defer func() {
			_, _ = haepariUnixRequest(t, context.Background(), sockPath, http.MethodPost, "/v1/locks/requests/"+legacyReqID+"/cancel", []byte(`{"force":false}`))
		}()

		// Inspect active mixed page via GET /v1/locks?lock=mulgae-review&attribution=1.
		mixStatus, mixBody := haepariUnixRequest(t, ctx, sockPath, http.MethodGet, "/v1/locks?lock=mulgae-review&attribution=1", nil)
		if mixStatus != http.StatusOK {
			t.Fatalf("mixed attribution=1 page: status=%d body=%s", mixStatus, mixBody)
		}
		var mixDoc struct {
			OK   bool `json:"ok"`
			Data struct {
				InstallationID string `json:"installation_id"`
				Requests       []struct {
					RequestID   string   `json:"request_id"`
					RequestKey  string   `json:"request_key"`
					GrantID     string   `json:"grant_id"`
					Generation  int64    `json:"generation"`
					State       string   `json:"state"`
					ContextRefs []string `json:"context_refs"`
				} `json:"requests"`
			} `json:"data"`
		}
		if err := json.Unmarshal(mixBody, &mixDoc); err != nil || !mixDoc.OK {
			t.Fatalf("decode mixed page: err=%v body=%s", err, mixBody)
		}
		var activeGrantID, activeRequestKey string
		var activeGeneration int64
		var activeRefs []string
		foundLegacyQueued := false
		for _, r := range mixDoc.Data.Requests {
			if r.State == "granted" && len(r.ContextRefs) == 3 && r.ContextRefs[0] == holderProjectRef && r.ContextRefs[2] == holderRef {
				activeGrantID = r.GrantID
				activeGeneration = r.Generation
				activeRequestKey = r.RequestKey
				activeRefs = slices.Clone(r.ContextRefs)
			}
			if r.RequestKey == legacyKey && r.State == "queued" && len(r.ContextRefs) == 0 {
				foundLegacyQueued = true
			}
		}
		if activeGrantID == "" || !foundLegacyQueued {
			t.Fatalf("expected mixed attributed granted + unattributed queued page, got: %s", mixBody)
		}
		assertObserverLocksPage(t, "v0.1.2 R4-01 mixed page", activeRequestKey, activeRefs)

		grantJSON, err := json.Marshal(map[string]any{
			"installation_id": mixDoc.Data.InstallationID,
			"lock_id":         "mulgae-review",
			"grant_id":        activeGrantID,
			"generation":      activeGeneration,
		})
		if err != nil {
			t.Fatal(err)
		}
		borrowEnv := append(slices.Clone(priorBaseEnv), "HAEPARI_LOCK_GRANT="+string(grantJSON))

		beforeCount := len(borrowProxy.snapshot())
		borrowRes := runMulgaeBinaryWithEnv(t, priorMulgae, borrowProject, borrowEnv, "review", "--head", "--roles", "logic", "--output", "json")
		afterExchanges := borrowProxy.snapshot()[beforeCount:]
		if borrowRes.exitCode != 0 {
			t.Fatalf("R4-01 prior-release borrower failed: exit=%d stderr=%q stdout=%s", borrowRes.exitCode, borrowRes.stderr, borrowRes.stdout)
		}
		sawHello, sawResource, sawUnoptedMixedPage := false, false, false
		borrowerReadCalls := 0
		for _, ex := range afterExchanges {
			if ex.Method != http.MethodGet {
				t.Fatalf("R4-01 prior-release borrower issued unexpected non-GET request %s %s", ex.Method, ex.RequestURI)
			}
			borrowerReadCalls++
			switch {
			case ex.RequestURI == "/v1/hello" && ex.StatusCode == http.StatusOK:
				sawHello = true
			case ex.RequestURI == "/v1/resources/mulgae-review" && ex.StatusCode == http.StatusOK:
				sawResource = true
			case strings.HasPrefix(ex.RequestURI, "/v1/locks?") && !strings.Contains(ex.RequestURI, "attribution=") && ex.StatusCode == http.StatusOK:
				// Verify the exact unopted HTTP response body returned to the
				// pre-EPIC-022 borrower contains BOTH the attributed holder's
				// request_key and the legacy unattributed waiter's request_key,
				// with zero context_refs keys anywhere in the response.
				var borrowerPage struct {
					OK   bool `json:"ok"`
					Data struct {
						Requests []map[string]json.RawMessage `json:"requests"`
					} `json:"data"`
				}
				if err := json.Unmarshal(ex.RespBody, &borrowerPage); err != nil || !borrowerPage.OK {
					t.Fatalf("decode borrower unopted locks response: err=%v body=%s", err, ex.RespBody)
				}
				var hasHolderKey, hasLegacyKey bool
				for idx, row := range borrowerPage.Data.Requests {
					if _, leaked := row["context_refs"]; leaked {
						t.Fatalf("borrower unopted GET /v1/locks response leaked context_refs on row %d: %s", idx, ex.RespBody)
					}
					var rk string
					if rawRK, ok := row["request_key"]; ok && json.Unmarshal(rawRK, &rk) == nil {
						if rk == activeRequestKey {
							hasHolderKey = true
						}
						if rk == legacyKey {
							hasLegacyKey = true
						}
					}
				}
				if hasHolderKey && hasLegacyKey {
					sawUnoptedMixedPage = true
				}
			}
		}
		if !sawHello || !sawResource || !sawUnoptedMixedPage {
			t.Fatalf("R4-01 prior-release borrower did not observe expected mixed unopted lock page: hello=%v resource=%v mixed_unopted_list=%v", sawHello, sawResource, sawUnoptedMixedPage)
		}
		// Parent attribution must be completely unchanged on Haepari v0.1.2.
		assertObserverLocksPage(t, "v0.1.2 R4-01 post-borrower parent intact", activeRequestKey, activeRefs)
		t.Logf("[evidence] R4-01 prior-release borrower (e29db95) decoded exact mixed Haepari v0.1.2 unopted lock page cleanly (%d read-only calls, both attributed+legacy request_keys present, 0 context_refs keys, 0 mutations, parent attribution intact)", borrowerReadCalls)

		// Cleanly cancel unattributed waiter and interrupt holder so it drains its provider and releases its grant cleanly.
		cancelStatus, cancelResp := haepariUnixRequest(t, ctx, sockPath, http.MethodPost, "/v1/locks/requests/"+legacyReqID+"/cancel", []byte(`{"force":false}`))
		if cancelStatus != http.StatusOK {
			t.Fatalf("cancel unattributed waiter: status=%d body=%s", cancelStatus, cancelResp)
		}
		if err := holderProc.command.Process.Signal(os.Interrupt); err != nil {
			t.Fatalf("signal holder interrupt: %v", err)
		}
		holderStopped = true
		holderRes := waitMulgaeBinary(t, holderProc)
		if holderRes.exitCode != 9 {
			t.Fatalf("R4-01 interrupted holder expected exit 9 (cancelled), got exit=%d stderr=%q stdout=%s", holderRes.exitCode, holderRes.stderr, holderRes.stdout)
		}
		scanSentinels(t, "v0.1.2-r401-holder", holderRes.stdout, holderRes.stderr)
		// Verify holder's grant was cleanly released on real Haepari v0.1.2.
		postStatus, postBody := haepariUnixRequest(t, ctx, sockPath, http.MethodGet, "/v1/locks?lock=mulgae-review&attribution=1", nil)
		if postStatus != http.StatusOK {
			t.Fatalf("post-release locks list: status=%d body=%s", postStatus, postBody)
		}
		var postDoc struct {
			OK   bool `json:"ok"`
			Data struct {
				Requests []struct {
					RequestKey string `json:"request_key"`
					State      string `json:"state"`
				} `json:"requests"`
			} `json:"data"`
		}
		if err := json.Unmarshal(postBody, &postDoc); err != nil || !postDoc.OK {
			t.Fatalf("decode post-release locks list: err=%v body=%s", err, postBody)
		}
		released := false
		for _, r := range postDoc.Data.Requests {
			if r.RequestKey == activeRequestKey && r.State == "released" {
				released = true
				break
			}
		}
		if !released {
			t.Fatalf("R4-01 holder grant %s was not cleanly released after interrupt: %s", activeRequestKey, postBody)
		}
	})

	// Finally verify EVERY LockReply.current returned by real Haepari v0.1.2 omitted context_refs.
	proxy.assertNoContextRefsInLockReplies(t)
}

// TestHaepariLockAttributionV011Evidence qualifies the built candidate Mulgae
// binary against an isolated prior Haepari v0.1.1 controller (which does NOT
// advertise attribution/v1) across CLI (with >16 caller refs), foreground MCP,
// and asynchronous MCP, proving byte-identical 4-field legacy acquire bodies
// and zero truncation diagnostics.
func TestHaepariLockAttributionV011Evidence(t *testing.T) {
	haepariV011 := verifyEvidenceBinary(t, "MULGAE_EVIDENCE_HAEPARI_V011", evidenceHaepariV011QualSHA256)

	source := repositoryRoot(t)
	binary := buildMulgaeBinary(t, source)
	rawCand, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	candSum := sha256.Sum256(rawCand)
	t.Logf("[evidence] candidate mulgae %s sha256 %s", binary, hex.EncodeToString(candSum[:]))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)

	_, sockPath, _ := startIsolatedRealHaepari(t, ctx, haepariV011, "mh11.")

	// Verify /v1/hello advertises advisory-lock/v1 and does NOT advertise attribution/v1.
	helloStatus, helloBody := haepariUnixRequest(t, ctx, sockPath, http.MethodGet, "/v1/hello", nil)
	if helloStatus != http.StatusOK {
		t.Fatalf("v0.1.1 /v1/hello status=%d body=%s", helloStatus, helloBody)
	}
	var helloDoc struct {
		OK   bool `json:"ok"`
		Data struct {
			InstallationID string   `json:"installation_id"`
			Capabilities   []string `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(helloBody, &helloDoc); err != nil || !helloDoc.OK {
		t.Fatalf("decode v0.1.1 /v1/hello: err=%v body=%s", err, helloBody)
	}
	if !slices.Contains(helloDoc.Data.Capabilities, ports.HaepariCapabilityAdvisoryLockV1) {
		t.Fatalf("v0.1.1 /v1/hello missing advisory-lock/v1: %v", helloDoc.Data.Capabilities)
	}
	if slices.Contains(helloDoc.Data.Capabilities, ports.HaepariCapabilityAttributionV1) {
		t.Fatalf("v0.1.1 /v1/hello unexpectedly advertised attribution/v1: %v", helloDoc.Data.Capabilities)
	}
	t.Logf("[evidence] haepari v0.1.1 hello installation=%s capabilities=%v (no attribution/v1)", helloDoc.Data.InstallationID, helloDoc.Data.Capabilities)

	proxy := startHaepariRecordingProxy(t, sockPath)

	native := integrationNativeHome(t, binary)
	providers := canonicalTestTempDir(t)
	bundle, node, launcher := fakeZCodeAppPaths(providers)
	buildFakeZCodeWithReport(t, source, node, launcher, filepath.Join(canonicalTestTempDir(t), "provider-v011.jsonl"), "success", "", contextRefsReport)
	reviewEnv := isolatedMulgaeEnvWithController(t, native, providers, proxy.Home)

	project := filepath.Join(canonicalTestTempDir(t), "project-v011")
	initializeReviewGitRepository(t, project)
	commitReviewTarget(t, project)
	initializeOfflineProvidersForRoles(t, binary, project, reviewEnv, "zcode", "logic", bundle)

	assertLegacyFourFieldAcquire := func(label, sessionID, runID string) {
		t.Helper()
		intent := evidenceReadIntentV4(t, project, sessionID, runID)
		if intent.SchemaVersion != artifactwire.HaepariLockIntentSchemaV4 ||
			intent.SendAttribution ||
			len(intent.ContextRefs) != 0 {
			t.Fatalf("%s: expected unattributed v4 intent, got %+v", label, intent)
		}
		ex, ok := proxy.findAcquireByRequestKey("mulgae-" + runID)
		if !ok {
			t.Fatalf("%s: missing POST /v1/locks/acquire for mulgae-%s", label, runID)
		}
		if ex.StatusCode != http.StatusOK {
			t.Fatalf("%s: acquire failed status=%d body=%s", label, ex.StatusCode, ex.RespBody)
		}
		if string(ex.ReqBody) != intent.PayloadJSON || bytes.Contains(ex.ReqBody, []byte("context_refs")) {
			t.Fatalf("%s: acquire body not byte-identical to 4-field payload_json:\ngot:  %s\nwant: %s", label, ex.ReqBody, intent.PayloadJSON)
		}
		t.Logf("[evidence] %s: byte-identical 4-field legacy acquire verified (%d bytes, 0 context_refs)", label, len(ex.ReqBody))
	}

	// 1. CLI with 14 explicit + 2 ambient refs (>16 candidates) -> 0 truncation stderr, byte-identical 4-field body.
	fourteen := contextRefsSequence("v011cli", 14)
	env16 := withAmbient(reviewEnv, ambientDocument([]any{"aq:" + contextRefsSentinel + ":v011amb:15", "aq:" + contextRefsSentinel + ":v011amb:16"}))
	resCLI := runMulgaeBinaryWithEnv(t, binary, project, env16, append([]string{"review", "--head", "--roles", "logic", "--output", "json"}, contextRefsFlags(fourteen)...)...)
	if resCLI.exitCode != 0 || len(resCLI.stderr) != 0 {
		t.Fatalf("v0.1.1 CLI 16-refs: exit=%d stderr=%q stdout=%s", resCLI.exitCode, resCLI.stderr, resCLI.stdout)
	}
	scanSentinels(t, "v0.1.1-cli-16", resCLI.stdout, resCLI.stderr)
	cliSess, cliRun := evidenceParseReviewEnvelope(t, resCLI)
	assertLegacyFourFieldAcquire("v0.1.1 CLI 16-refs", cliSess, cliRun)

	// 2. Foreground MCP (run_review) and Asynchronous MCP (start_review / await_review) against real Haepari v0.1.1.
	mcpClient := startEvidenceMCP(t, ctx, binary, project, reviewEnv)
	fgRes, fgFrame, err := mcpClient.toolRaw("run_review", map[string]any{
		"target":       map[string]any{"kind": "head"},
		"roles":        []string{"logic"},
		"context_refs": []string{"aq:" + contextRefsSentinel + ":v011mcpfg:1"},
	})
	if err != nil || fgRes["outcome"] != "success" {
		t.Fatalf("v0.1.1 MCP run_review: %v / %v", fgRes, err)
	}
	scanSentinels(t, "v0.1.1-mcp-fg-raw-frame", fgFrame, mcpClient.stderr.Bytes())
	fgData := fgRes["data"].(map[string]any)
	assertLegacyFourFieldAcquire("v0.1.1 MCP run_review", fgData["session_id"].(string), fgData["run_id"].(string))

	asyncStart, asyncStartFrame, err := mcpClient.toolRaw("start_review", map[string]any{
		"target":       map[string]any{"kind": "head"},
		"roles":        []string{"logic"},
		"context_refs": []string{"aq:" + contextRefsSentinel + ":v011mcpasync:1"},
	})
	if err != nil || asyncStart["outcome"] != "success" {
		t.Fatalf("v0.1.1 MCP start_review: %v / %v", asyncStart, err)
	}
	scanSentinels(t, "v0.1.1-mcp-start-raw-frame", asyncStartFrame, mcpClient.stderr.Bytes())
	invID := asyncStart["data"].(map[string]any)["invocation_id"].(string)
	asyncDone, asyncDoneFrame, err := mcpClient.toolRaw("await_review", map[string]any{"invocation_id": invID})
	if err != nil || asyncDone["outcome"] != "success" {
		t.Fatalf("v0.1.1 MCP await_review: %v / %v", asyncDone, err)
	}
	v011MCPStdout, v011MCPSterr := mcpClient.closeAndWait(t)
	scanSentinels(t, "v0.1.1-mcp-full-stdout-and-stderr", asyncDoneFrame, v011MCPStdout, v011MCPSterr)
	if strings.Contains(string(v011MCPStdout), "haepari lock attribution truncated") || len(v011MCPSterr) != 0 {
		t.Fatalf("v0.1.1 MCP emitted unexpected truncation warning or stderr (expected 0 truncation diagnostics): stderr=%q", string(v011MCPSterr))
	}
	asyncData := asyncDone["data"].(map[string]any)
	assertLegacyFourFieldAcquire("v0.1.1 MCP start_review/await_review", asyncData["session_id"].(string), asyncData["run_id"].(string))

	// Verify 3 acquires and 3 releases succeeded on real Haepari v0.1.1.
	acquires, releases := 0, 0
	for _, ex := range proxy.snapshot() {
		if ex.StatusCode != http.StatusOK {
			continue
		}
		if ex.Method == http.MethodPost && ex.RequestURI == "/v1/locks/acquire" {
			acquires++
		}
		if ex.Method == http.MethodPost && strings.HasSuffix(ex.RequestURI, "/release") {
			releases++
		}
	}
	if acquires != 3 || releases != 3 {
		t.Fatalf("v0.1.1 expected 3 acquires and 3 releases, got acquires=%d releases=%d", acquires, releases)
	}
	t.Logf("[evidence] haepari v0.1.1 verified %d acquires and %d releases cleanly (0 truncation diagnostics)", acquires, releases)
}
