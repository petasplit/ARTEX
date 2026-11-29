package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBundledBrowserMCPUsesNodeExecutableNotCmdLauncher(t *testing.T) {
	root := t.TempDir()
	node := filepath.Join(root, "node.exe")
	cli := filepath.Join(root, "cli.js")
	if err := os.WriteFile(node, []byte("node"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, []byte("cli"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_BUNDLED_NODE", node)
	t.Setenv("ARTEX_BUNDLED_MCP_CLI", cli)
	args := []string{"--browser", "chromium", "--headless"}
	command, got, bundled := resolveBundledBrowserMCP("playwright-mcp", args)
	if !bundled || command != node || !reflect.DeepEqual(got, append([]string{cli}, args...)) {
		t.Fatalf("bundled command=%q argv=%q allowed=%t", command, got, bundled)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: command, Args: raw}
	if !isSharedBrowserMCP(row) || !isPlaywrightMCPClient(row) {
		t.Fatal("bundled Node CLI escaped shared-browser accounting recognition")
	}
	again, same, ok := resolveBundledBrowserMCP(command, got)
	if !ok || again != command || !reflect.DeepEqual(same, got) {
		t.Fatal("browser MCP sync added duplicate node CLI on repeated runs")
	}
	unchanged, _, rewritten := resolveBundledBrowserMCP("custom-tool.exe", args)
	if rewritten || unchanged != "custom-tool.exe" {
		t.Fatal("custom operator MCP was unexpectedly replaced")
	}
}

func TestBundledBrowserMCPRejectsDamagedRuntimePaths(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ARTEX_BUNDLED_NODE", filepath.Join(root, "missing.exe"))
	t.Setenv("ARTEX_BUNDLED_MCP_CLI", filepath.Join(root, "missing.js"))
	command, _, changed := resolveBundledBrowserMCP("playwright-mcp", nil)
	if changed || command != "playwright-mcp" {
		t.Fatal("missing bundled runtime was allowed")
	}
}
