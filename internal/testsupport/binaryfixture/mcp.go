//go:build darwin && arm64

package binaryfixture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"testing"
)

type CoordinationMCP struct {
	input  io.WriteCloser
	output *bufio.Reader
	id     int
}

func StartCoordinationMCP(t testing.TB, ctx context.Context, binary, project string, environment []string) *CoordinationMCP {
	t.Helper()
	command := exec.CommandContext(ctx, binary, "mcp", "--project-root", project)
	command.Dir, command.Env = t.TempDir(), environment
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		if err := command.Wait(); err != nil {
			t.Errorf("MCP process: %v / %s", err, stderr.String())
		}
	})
	client := &CoordinationMCP{input: input, output: bufio.NewReader(output)}
	if _, err := client.RPC("initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "coordination-fixture", "version": "1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(input, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		t.Fatal(err)
	}
	return client
}

func (client *CoordinationMCP) RPC(method string, params any) (json.RawMessage, error) {
	client.id++
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": client.id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintln(client.input, string(raw)); err != nil {
		return nil, err
	}
	line, err := client.output.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var response struct {
		ID     int             `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(line, &response); err != nil {
		return nil, err
	}
	if response.ID != client.id || len(response.Error) != 0 {
		return nil, fmt.Errorf("unexpected MCP response: %s", line)
	}
	return response.Result, nil
}

func (client *CoordinationMCP) Tool(name string, arguments any) (map[string]any, error) {
	raw, err := client.RPC("tools/call", map[string]any{"name": name, "arguments": arguments})
	if err != nil {
		return nil, err
	}
	var result struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	return result.Structured, nil
}
