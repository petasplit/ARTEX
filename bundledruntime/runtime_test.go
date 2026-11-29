package bundledruntime

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func archive(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range entries {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEmbeddedRuntimeZipSafeExtraction(t *testing.T) {
	root := t.TempDir()
	valid := archive(t, map[string]string{
		"runtime-manifest.json":                                `{"schema":1,"platform":"windows-amd64","python":"3.14","playwright_python":"1.65.2","cryptography":"50.0.2","node":"v22","playwright_mcp":"0.0.86","python_exe_sha256":"11a4a60b518bf24989d481468076e5d5982884626aed9faeb35b8576fcd223e1","node_exe_sha256":"545ea538461003efdc8c81c244531b003f6f26cfccf6c0073b3239fdedf49446","chromium_exe_sha256":"9390ef32addf32bfdea786bc1e20679592498068bcbfcd357ea10ab64ea35e47"}`,
		"python/python.exe":                                    "python",
		"python/python314._pth":                                "python314.zip",
		"node/node.exe":                                        "node",
		"bin/playwright-mcp.cmd":                               "launcher",
		"mcp/node_modules/@playwright/mcp/cli.js":              "cli",
		"mcp/node_modules/@playwright/mcp/lib/server.js":       "module",
		"skills/authenticated-browser-engine/scripts/crawl.py": "browser",
		"skills/specialist-review-suite/scripts/pipeline.py":   "review",
		"browsers/chromium-42/chrome-win64/chrome.exe":         "chrome",
	})
	if err := extract(valid, root); err != nil {
		t.Fatal(err)
	}
	if err := verifyRuntimeFiles(runtimePaths(root)); err != nil {
		t.Fatal(err)
	}
	if manifest, err := ReadManifest(runtimePaths(root)); err != nil || manifest.Playwright != "1.65.2" {
		t.Fatalf("embedded dependency manifest failed: %+v %v", manifest, err)
	}
	if err := verifyCriticalBytes(valid, root); err != nil {
		t.Fatal("embedded cache integrity verification failed:", err)
	}
	if err := os.WriteFile(filepath.Join(root, "python", "python314._pth"),
		[]byte("import site\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCriticalBytes(valid, root); err == nil {
		t.Fatal("modified Python import path passed embedded archive verification")
	}
	// Restore the pinned config, then mutate a transitive Node dependency.
	// The entire embedded runtime must be checked, not only its CLI.
	if err := os.WriteFile(filepath.Join(root, "python", "python314._pth"),
		[]byte("python314.zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	mod := filepath.Join(root, "mcp", "node_modules", "@playwright", "mcp", "lib", "server.js")
	if err := os.WriteFile(mod, []byte("modified"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCriticalBytes(valid, root); err == nil {
		t.Fatal("modified transitive Node dependency passed embedded archive verification")
	}
	if err := os.WriteFile(mod, []byte("module"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "python", "Lib", "site-packages"), 0o700); err != nil {
		t.Fatal(err)
	}
	startupHook := filepath.Join(root, "python", "Lib", "site-packages", "sitecustomize.py")
	if err := os.WriteFile(startupHook, []byte("print('untrusted startup hook')"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCriticalBytes(valid, root); err == nil {
		t.Fatal("unlisted Python startup hook was accepted in bundled runtime cache")
	}
	if st, err := os.Lstat(filepath.Join(root, "python", "python.exe")); err != nil || !st.Mode().IsRegular() {
		t.Fatal("runtime was not extracted")
	}
}

func TestEmbeddedRuntimeZipRejectsTraversalAndDuplicates(t *testing.T) {
	for _, name := range []string{"../bad", "/absolute", "foo/../bad", "a\\b", "C:/windows/system32/evil", ".hidden"} {
		t.Run(name, func(t *testing.T) {
			if err := extract(archive(t, map[string]string{name: "x"}), t.TempDir()); err == nil {
				t.Fatal("unsafe runtime entry was accepted")
			}
		})
	}
	buf := archive(t, map[string]string{"python/python.exe": "good"})
	root := t.TempDir()
	if err := extract(buf, root); err != nil {
		t.Fatal(err)
	}
	if err := extract(buf, root); err == nil {
		t.Fatal("existing file must not be overwritten")
	}
}

func TestRegularBuildHasNoEmbeddedRuntime(t *testing.T) {
	if !Present() {
		paths, err := Ensure()
		if err != nil || paths.Root != "" {
			t.Fatalf("default build unexpectedly tried to unpack: %+v %v", paths, err)
		}
	}
}
