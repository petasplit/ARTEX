package server

// Server-side accounting for ARTEX's *native Playwright MCP browser calls*.
// Every browser MCP tool (read-only and interactive) shares one task-level
// counter. This is a TOOL-CALL budget, not an HTTP-request quota: a single
// browser action may produce multiple network requests. Python's optional
// standalone browser runner currently has a separate request counter.
//
// Only bounded fixed labels are persisted. Never store URLs, selectors,
// credentials, cookies, CDP tokens, prompts or raw tool arguments.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const nativeBrowserProgressName = "native-browser-progress.json"

type nativeBrowserProgress struct {
	Schema      int    `json:"schema"`
	Runner      string `json:"runner"`
	Calls       int    `json:"calls"`
	Denied      int    `json:"denied"`
	Limit       int    `json:"limit"`
	IntentID    int64  `json:"intent_id"`
	LastAction  string `json:"last_action"`
	LastState   string `json:"last_state"`
	UpdatedUnix int64  `json:"updated_at_unix"`
}

type nativeBrowserTracker struct {
	mu       sync.Mutex
	root     string
	limit    int
	cfgError error
	tasks    map[int64]nativeBrowserProgress
}

func nativeBrowserLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 100000 {
		return 0, errors.New("ARTEX_NATIVE_BROWSER_TOOL_LIMIT must be an integer between 1 and 100000 or 0 (disabled)")
	}
	return n, nil
}

// RequiresSharedBrowser reports whether the operator explicitly requires
// native browser accounting. With this enabled the MCP must not fall back to
// an unaccounted private Chromium when the server-managed browser is absent.
// Malformed settings also fail closed instead of quietly switching off policy.
func (t *nativeBrowserTracker) RequiresSharedBrowser() bool {
	return t != nil && (t.cfgError != nil || t.limit > 0)
}

// Native browser call budget defaults to disabled for compatibility. Operator
// enables it with ARTEX_NATIVE_BROWSER_TOOL_LIMIT, e.g. 400.
func newNativeBrowserTracker(root string) *nativeBrowserTracker {
	limit, err := nativeBrowserLimit(os.Getenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT"))
	return &nativeBrowserTracker{
		root: root, limit: limit, cfgError: err,
		tasks: make(map[int64]nativeBrowserProgress),
	}
}

// One process-level tracker is shared by browser MCP wrappers and the
// operator-approved managed browser-plan host tool. Separate per-worker
// caches could otherwise oversubscribe the same durable task limit.
var nativeBrowserTrackers sync.Map

func sharedNativeBrowserTracker(root string) *nativeBrowserTracker {
	if root == "" {
		return newNativeBrowserTracker(root)
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return newNativeBrowserTracker(root)
	}
	if saved, ok := nativeBrowserTrackers.Load(absolute); ok {
		return saved.(*nativeBrowserTracker)
	}
	candidate := newNativeBrowserTracker(absolute)
	saved, _ := nativeBrowserTrackers.LoadOrStore(absolute, candidate)
	return saved.(*nativeBrowserTracker)
}

func nativeBrowserToolAction(tool string) string {
	switch {
	case browserToolIsReadOnly(tool):
		return "read"
	case strings.Contains(tool, "navigate"), strings.Contains(tool, "goto"),
		strings.Contains(tool, "tabs"):
		return "navigate"
	default:
		return "interact"
	}
}

func (t *nativeBrowserTracker) path(taskID int64) string {
	return filepath.Join(t.root, "tasks", strconv.FormatInt(taskID, 10), nativeBrowserProgressName)
}

func (t *nativeBrowserTracker) loadLocked(taskID int64) (nativeBrowserProgress, error) {
	if p, ok := t.tasks[taskID]; ok {
		return p, nil
	}
	state := nativeBrowserProgress{Schema: 1, Runner: "artex-native-mcp-v1", Limit: t.limit}
	if t.root == "" {
		return state, errors.New("native browser progress workspace is unavailable")
	}
	path := t.path(taskID)
	file, err := os.Lstat(path)
	if err == nil {
		if !file.Mode().IsRegular() || file.Size() > 16<<10 || file.Size() < 2 {
			return state, errors.New("invalid native browser progress file")
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil || json.Unmarshal(raw, &state) != nil ||
			state.Schema != 1 || state.Runner != "artex-native-mcp-v1" ||
			state.Calls < 0 || state.Calls > 10000000 ||
			state.Denied < 0 || state.Denied > 10000000 {
			return state, errors.New("invalid native browser progress content")
		}
	} else if !os.IsNotExist(err) {
		return state, errors.New("native browser progress is inaccessible")
	}
	state.Limit = t.limit
	t.tasks[taskID] = state
	return state, nil
}

func (t *nativeBrowserTracker) saveLocked(taskID int64, state nativeBrowserProgress) error {
	if t.root == "" {
		return errors.New("native browser progress directory is unavailable")
	}
	taskDir := filepath.Dir(t.path(taskID))
	if err := os.MkdirAll(taskDir, 0o700); err != nil {
		return errors.New("cannot prepare native browser progress directory")
	}
	for _, dir := range []string{t.root, filepath.Join(t.root, "tasks"), taskDir} {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe native browser progress directory")
		}
	}
	target := t.path(taskID)
	if st, err := os.Lstat(target); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("unsafe native browser progress destination")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("native browser progress destination inaccessible")
	}
	content, err := json.Marshal(state)
	if err != nil {
		return errors.New("native browser progress marshal failed")
	}
	temp, err := os.CreateTemp(taskDir, ".native-browser-*")
	if err != nil {
		return errors.New("native browser progress temporary file unavailable")
	}
	tmpName := temp.Name()
	defer os.Remove(tmpName)
	if _, err = temp.Write(append(content, '\n')); err != nil {
		_ = temp.Close()
		return errors.New("native browser progress write failed")
	}
	if err = temp.Close(); err != nil {
		return errors.New("native browser progress close failed")
	}
	if err = os.Rename(tmpName, target); err != nil {
		return errors.New("native browser progress replacement failed")
	}
	return nil
}

// reserve charges exactly one browser MCP tool call before execution. A failed
// persist is fail-closed when the tracker is configured, rather than claiming
// a request budget was enforced without a durable counter.
func (t *nativeBrowserTracker) reserve(taskID, intentID int64, tool string) (bool, error) {
	if t == nil || taskID <= 0 {
		return true, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cfgError != nil {
		return false, t.cfgError
	}
	state, err := t.loadLocked(taskID)
	if err != nil {
		return false, err
	}
	if t.limit > 0 && state.Calls >= t.limit {
		state.Denied++
		state.LastState = "quota_blocked"
		state.LastAction = "none"
	} else {
		state.Calls++
		state.LastState = "allowed"
		state.LastAction = nativeBrowserToolAction(tool)
	}
	state.IntentID, state.UpdatedUnix = intentID, time.Now().Unix()
	if err := t.saveLocked(taskID, state); err != nil {
		return false, err
	}
	t.tasks[taskID] = state
	return state.LastState == "allowed", nil
}

func (t *nativeBrowserTracker) recordGateBlock(taskID, intentID int64) {
	if t == nil || taskID <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	state, err := t.loadLocked(taskID)
	if err != nil {
		return
	}
	state.Denied++
	state.LastState = "gate_blocked"
	state.LastAction = "none"
	state.IntentID, state.UpdatedUnix = intentID, time.Now().Unix()
	if t.saveLocked(taskID, state) == nil {
		t.tasks[taskID] = state
	}
}

func nativeBrowserQuotaRefusal() string {
	return fmt.Sprintf("Native shared-browser tool-call budget exhausted or unavailable. " +
		"Stop calling browser MCP tools and review the operator's ARTEX_NATIVE_BROWSER_TOOL_LIMIT setting. " +
		"This budget is for browser tool calls, not HTTP requests.")
}
