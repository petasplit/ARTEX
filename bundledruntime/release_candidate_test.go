package bundledruntime

import "testing"

// This test exists on the release-candidate validation PR to ensure that
// publishing an all-in-one EXE without its embedded dependency inventory is
// rejected even if the basic Python and Chromium files were present.
func TestReleaseCandidateRequiresEmbeddedDependencyInventory(t *testing.T) {
	root := t.TempDir()
	data := archive(t, map[string]string{
		"python/python.exe": "python",
		"python/python314._pth": "python314.zip",
		"node/node.exe": "node",
		"bin/playwright-mcp.cmd": "wrapper",
		"mcp/node_modules/@playwright/mcp/cli.js": "cli",
		"skills/authenticated-browser-engine/scripts/crawl.py": "crawl",
		"skills/specialist-review-suite/scripts/pipeline.py": "review",
		"browsers/chromium-42/chrome-win64/chrome.exe": "chrome",
	})
	if err := extract(data, root); err != nil {
		t.Fatal(err)
	}
	if err := verifyCriticalBytes(data, root); err == nil {
		t.Fatal("release candidate missing runtime dependency manifest was accepted")
	}
}
