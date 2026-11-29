package server

import (
	"os"
	"path/filepath"
	"strings"
)

// resolveBundledBrowserMCP uses the embedded node.exe directly rather than
// relying on Windows cmd.exe to launch a .cmd wrapper. It rewrites only the
// seeded ARTEX Playwright MCP command, not an operator's custom MCP setup.
// Both paths originate from the verified single-file runtime cache.
func resolveBundledBrowserMCP(command string, args []string) (string, []string, bool) {
	node := strings.TrimSpace(os.Getenv("ARTEX_BUNDLED_NODE"))
	cli := strings.TrimSpace(os.Getenv("ARTEX_BUNDLED_MCP_CLI"))
	if node == "" || cli == "" {
		return command, args, false
	}
	for _, path := range []string{node, cli} {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return command, args, false
		}
	}
	if filepath.Clean(command) == filepath.Clean(node) &&
		len(args) > 0 && filepath.Clean(args[0]) == filepath.Clean(cli) {
		return command, args, true
	}
	if command != "playwright-mcp" {
		return command, args, false
	}
	// The ARTEX seeded browser MCP has browser/help/proxy flags only.
	// This is a browser config synchronization, not an arbitrary command
	// or argument injection mechanism for external MCP servers.
	return node, append([]string{cli}, args...), true
}

func isBundledPlaywrightMCPClient(command string, args []string) bool {
	node := strings.TrimSpace(os.Getenv("ARTEX_BUNDLED_NODE"))
	cli := strings.TrimSpace(os.Getenv("ARTEX_BUNDLED_MCP_CLI"))
	return node != "" && cli != "" &&
		filepath.Clean(command) == filepath.Clean(node) &&
		len(args) > 0 && filepath.Clean(args[0]) == filepath.Clean(cli)
}
