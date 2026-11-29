// Package bundledruntime extracts a verified, optional Windows runtime that
// is embedded in a self-contained ARTEX executable. Standard builds contain
// no Python, Playwright, Chromium or skills payload and behave as before.
package bundledruntime

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Manifest identifies the exact browser runtimes compiled into the
// Windows single-file edition. It contains no credentials or user data.
type Manifest struct {
	Schema          int    `json:"schema"`
	Platform        string `json:"platform"`
	Python          string `json:"python"`
	Playwright      string `json:"playwright_python"`
	Cryptography    string `json:"cryptography"`
	Node            string `json:"node"`
	PlaywrightMCP   string `json:"playwright_mcp"`
	PythonSHA256    string `json:"python_exe_sha256"`
	NodeSHA256      string `json:"node_exe_sha256"`
	ChromiumSHA256  string `json:"chromium_exe_sha256"`
}

func ReadManifest(paths Paths) (Manifest, error) {
	var info Manifest
	name := filepath.Join(paths.Root, "runtime-manifest.json")
	stat, err := os.Lstat(name)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 16384 {
		return info, errors.New("embedded dependency manifest missing")
	}
	data, err := os.ReadFile(name)
	if err != nil || json.Unmarshal(data, &info) != nil {
		return info, errors.New("embedded dependency manifest invalid")
	}
	if info.Schema != 1 || info.Platform != "windows-amd64" ||
		info.Python == "" || info.Playwright == "" || info.Node == "" ||
		info.Cryptography == "" || info.PlaywrightMCP == "" {
		return info, errors.New("embedded dependency manifest incomplete")
	}
	// In addition to verifying every file against the archive embedded in
	// ARTEX, check that the version inventory actually names the executables
	// it claims to document.
	checks := []struct {
		path   string
		digest string
	}{
		{paths.Python, info.PythonSHA256},
		{paths.Node, info.NodeSHA256},
	}
	browser, _ := filepath.Glob(filepath.Join(paths.BrowserRoot, "chromium-*", "chrome-win64", "chrome.exe"))
	if len(browser) != 1 {
		return info, errors.New("embedded dependency manifest cannot identify Chromium")
	}
	checks = append(checks, struct {
		path   string
		digest string
	}{browser[0], info.ChromiumSHA256})
	for _, check := range checks {
		if len(check.digest) != sha256.Size*2 {
			return info, errors.New("embedded dependency manifest has invalid SHA-256")
		}
		file, err := os.Open(check.path)
		if err != nil {
			return info, errors.New("embedded dependency executable missing")
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, file)
		_ = file.Close()
		if copyErr != nil || hex.EncodeToString(h.Sum(nil)) != check.digest {
			return info, errors.New("embedded dependency manifest SHA-256 mismatch")
		}
	}
	return info, nil
}

type Paths struct {
	Root        string
	Python      string
	Skills      string
	BrowserRoot string
	Node        string
	NodeDir     string
	BinDir      string
	MCPCLI      string
}

const (
	maxFiles       = 40000
	maxArchiveSize = 2 << 30
	maxTotalSize   = 4 << 30
)

func Present() bool { return len(payload()) > 0 }

// Ensure installs the complete runtime into a versioned, per-user cache.
// The payload is not unpacked into an agent-writable intent workspace.
// A failed or partially unpacked payload never falls back to ambient Python.
func Ensure() (Paths, error) {
	data := payload()
	if len(data) == 0 {
		return Paths{}, nil
	}
	if runtime.GOOS != "windows" {
		return Paths{}, errors.New("embedded Windows runtime on non-Windows OS")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return Paths{}, err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	parent := filepath.Join(cache, "ARTEX", "bundled-runtime")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return Paths{}, err
	}
	root := filepath.Join(parent, digest[:24])
	paths := runtimePaths(root)
	if bundleInstalled(root, digest) {
		if err := verifyRuntimeFiles(paths); err != nil {
			return Paths{}, err
		}
		if err := verifyCriticalBytes(data, root); err != nil {
			return Paths{}, err
		}
		return paths, nil
	}
	if _, err := os.Stat(root); err == nil {
		return Paths{}, errors.New("incomplete or modified bundled runtime cache; manual review required")
	} else if !os.IsNotExist(err) {
		return Paths{}, err
	}
	staging, err := os.MkdirTemp(parent, ".artex-runtime-*")
	if err != nil {
		return Paths{}, err
	}
	defer os.RemoveAll(staging)
	if err = extract(data, staging); err != nil {
		return Paths{}, err
	}
	if err = verifyRuntimeFiles(runtimePaths(staging)); err != nil {
		return Paths{}, err
	}
	if err = os.WriteFile(filepath.Join(staging, ".bundle-sha256"), []byte(digest+"\n"), 0o600); err != nil {
		return Paths{}, err
	}
	if err = os.Rename(staging, root); err != nil {
		// Another ARTEX instance may have extracted the same signed payload.
		if !bundleInstalled(root, digest) {
			return Paths{}, fmt.Errorf("bundled runtime install failed: %w", err)
		}
	}
	if err = verifyRuntimeFiles(paths); err != nil {
		return Paths{}, err
	}
	if err = verifyCriticalBytes(data, root); err != nil {
		return Paths{}, err
	}
	return paths, nil
}

// Verify checks real embedded interpreter imports. It is used by the
// Windows self-contained CI smoke and the optional operator CLI check.
func Verify(paths Paths) error {
	if err := verifyRuntimeFiles(paths); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	// Verify actual headless Chromium startup rather than just the presence
	// of a chrome.exe file. The only page opened is about:blank; no network.
	probe := "from playwright.sync_api import sync_playwright\n" +
		"with sync_playwright() as p:\n" +
		"    b = p.chromium.launch(headless=True)\n" +
		"    page = b.new_page()\n" +
		"    page.goto('about:blank')\n" +
		"    b.close()\n"
	command := exec.CommandContext(ctx, paths.Python, "-c", probe)
	command.Env = append(os.Environ(), "PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"PLAYWRIGHT_BROWSERS_PATH="+paths.BrowserRoot)
	if err := command.Run(); err != nil {
		return errors.New("embedded Python/Playwright could not launch Chromium")
	}
	node := exec.CommandContext(ctx, paths.Node, paths.MCPCLI, "--help")
	if err := node.Run(); err != nil {
		return errors.New("embedded Node.js Playwright MCP CLI could not start")
	}
	entries, err := filepath.Glob(filepath.Join(paths.BrowserRoot, "chromium-*", "chrome-win64", "chrome.exe"))
	if err != nil || len(entries) == 0 {
		return errors.New("embedded Chromium executable is missing")
	}
	return nil
}

// verifyCriticalBytes checks every bundled file against the immutable ZIP
// compiled into ARTEX, rather than trusting a marker file in the writable
// cache. This detects modified Python/Node dependencies on a later launch;
// it is not a defence against a process running as the same OS user that
// changes files between verification and launch.
func verifyCriticalBytes(data []byte, root string) error {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return errors.New("embedded runtime archive unavailable")
	}
	critical := map[string]bool{
		"python/python.exe": true,
		"runtime-manifest.json": true,
		"python/python314._pth": true,
		"node/node.exe": true,
		"mcp/node_modules/@playwright/mcp/cli.js": true,
		"bin/playwright-mcp.cmd": true,
		"skills/authenticated-browser-engine/scripts/crawl.py": true,
		"skills/specialist-review-suite/scripts/pipeline.py": true,
	}
	foundBrowser := false
	expectedFiles := make(map[string]bool, len(reader.File))
	for _, entry := range reader.File {
		name := entry.Name
		isBrowser := strings.HasPrefix(name, "browsers/chromium-") &&
			strings.HasSuffix(name, "/chrome-win64/chrome.exe")
		if entry.FileInfo().IsDir() {
			continue
		}
		expectedFiles[filepath.Clean(filepath.FromSlash(name))] = true
		// Hash every packaged module and browser resource, not just the
		// top-level executables. Compromising a transitive Python/Node file
		// is as dangerous as replacing python.exe or the Playwright CLI.
		stream, err := entry.Open()
		if err != nil {
			return errors.New("embedded runtime file unreadable")
		}
		expected := sha256.New()
		_, copyErr := io.Copy(expected, stream)
		_ = stream.Close()
		if copyErr != nil {
			return errors.New("embedded runtime hash unavailable")
		}
		file := filepath.Join(root, filepath.FromSlash(name))
		stat, err := os.Lstat(file)
		if err != nil || !stat.Mode().IsRegular() || stat.Mode()&os.ModeSymlink != 0 {
			return errors.New("bundled executable or skill missing from user cache")
		}
		body, err := os.Open(file)
		if err != nil {
			return errors.New("bundled runtime file unreadable")
		}
		actual := sha256.New()
		_, copyErr = io.Copy(actual, body)
		_ = body.Close()
		if copyErr != nil || !bytes.Equal(expected.Sum(nil), actual.Sum(nil)) {
			return errors.New("bundled runtime cache differs from embedded executable")
		}
		delete(critical, name)
		if isBrowser {
			foundBrowser = true
		}
	}
	if len(critical) != 0 || !foundBrowser {
		return errors.New("embedded runtime missing required files")
	}
	// Prevent adding an untracked sitecustomize.py, .pth hook, DLL or
	// replacement Node module to the user-cache execution directory. The
	// only file ARTEX adds outside the compiled archive is its own marker.
	if err := filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("bundled runtime contains an unapproved symlink")
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		if rel == ".bundle-sha256" || expectedFiles[rel] {
			return nil
		}
		return errors.New("bundled runtime contains an unexpected file")
	}); err != nil {
		return err
	}
	return nil
}

func runtimePaths(root string) Paths {
	return Paths{
		Root:        root,
		Python:      filepath.Join(root, "python", "python.exe"),
		Skills:      filepath.Join(root, "skills"),
		BrowserRoot: filepath.Join(root, "browsers"),
		Node:        filepath.Join(root, "node", "node.exe"),
		NodeDir:     filepath.Join(root, "node"),
		BinDir:      filepath.Join(root, "bin"),
		MCPCLI:      filepath.Join(root, "mcp", "node_modules", "@playwright", "mcp", "cli.js"),
	}
}

func bundleInstalled(root, digest string) bool {
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return false
	}
	marker := filepath.Join(root, ".bundle-sha256")
	fi, err := os.Lstat(marker)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 100 {
		return false
	}
	data, err := os.ReadFile(marker)
	return err == nil && string(data) == digest+"\n"
}

func verifyRuntimeFiles(paths Paths) error {
	for _, file := range []string{
		paths.Python,
		filepath.Join(paths.Root, "runtime-manifest.json"),
		paths.Node,
		paths.MCPCLI,
		filepath.Join(paths.BinDir, "playwright-mcp.cmd"),
		filepath.Join(paths.Skills, "authenticated-browser-engine", "scripts", "crawl.py"),
		filepath.Join(paths.Skills, "specialist-review-suite", "scripts", "pipeline.py"),
	} {
		st, err := os.Lstat(file)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("bundled runtime is missing a required executable or skill")
		}
	}
	stat, err := os.Lstat(paths.BrowserRoot)
	if err != nil || !stat.IsDir() || stat.Mode()&os.ModeSymlink != 0 {
		return errors.New("bundled Playwright Chromium directory missing")
	}
	return nil
}

func extract(data []byte, root string) error {
	if len(data) > maxArchiveSize {
		return errors.New("embedded archive exceeds size limit")
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	if len(z.File) > maxFiles {
		return errors.New("embedded archive has too many files")
	}
	var total uint64
	for _, f := range z.File {
		name := f.Name
		clean := path.Clean(name)
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") ||
			strings.Contains(name, ":") || clean == "." || clean == ".." ||
			strings.HasPrefix(clean, "../") || clean != strings.TrimSuffix(name, "/") ||
			strings.HasPrefix(name, ".") {
			return fmt.Errorf("unsafe embedded runtime entry")
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 || (!mode.IsRegular() && !f.FileInfo().IsDir()) {
			return errors.New("embedded runtime contains a nonregular file")
		}
		total += f.UncompressedSize64
		if total > maxTotalSize {
			return errors.New("embedded runtime expands beyond size limit")
		}
		destination := filepath.Join(root, filepath.FromSlash(clean))
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(destination, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			return err
		}
		stream, err := f.Open()
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			_ = stream.Close()
			return err
		}
		n, copyErr := io.CopyN(dst, stream, int64(f.UncompressedSize64)+1)
		closeErr := dst.Close()
		_ = stream.Close()
		if copyErr != io.EOF || uint64(n) != f.UncompressedSize64 || closeErr != nil {
			return errors.New("embedded runtime file failed size or integrity check")
		}
	}
	return nil
}
