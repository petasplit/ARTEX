// Package networkquota provides an opt-in, cross-process HTTP request ledger.
// It is shared by Go HTTP paths and the managed Python browser runner through
// one SQLite database. It is NOT a firewall: unmanaged sockets or tools that
// bypass these adapters must be blocked at the OS/network egress boundary.
package networkquota

import (
    "context"
    "database/sql"
    "errors"
    "os"
    "path/filepath"
    "strconv"
    "strings"
    "sync"

    _ "modernc.org/sqlite"
)

var (
    ErrConfig = errors.New("network quota configuration invalid")
    ErrLimit = errors.New("task network request quota exhausted")
    ErrScope = errors.New("task identity required for quota")
    pool sync.Map
)

const (
    dbEnv = "ARTEX_NETWORK_QUOTA_DB"
    limitEnv = "ARTEX_NETWORK_QUOTA_LIMIT"
)

func Config() (string, int, bool, error) {
    path := strings.TrimSpace(os.Getenv(dbEnv))
    raw := strings.TrimSpace(os.Getenv(limitEnv))
    if path == "" && raw == "" { return "", 0, false, nil }
    n, err := strconv.Atoi(raw)
    if path == "" || err != nil || n < 1 || n > 10000000 || !filepath.IsAbs(path) {
        return "", 0, false, ErrConfig
    }
    path = filepath.Clean(path)
    d, err := os.Lstat(filepath.Dir(path))
    if err != nil || !d.IsDir() || d.Mode()&os.ModeSymlink != 0 {
        return "", 0, false, ErrConfig
    }
    if st, err := os.Lstat(path); err == nil {
        if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
            return "", 0, false, ErrConfig
        }
    } else if !os.IsNotExist(err) {
        return "", 0, false, ErrConfig
    }
    return path, n, true, nil
}

func database(path string) (*sql.DB, error) {
    if previous, found := pool.Load(path); found {
        return previous.(*sql.DB), nil
    }
    db, err := sql.Open("sqlite", path)
    if err != nil { return nil, err }
    db.SetMaxOpenConns(1)
    for _, query := range []string{
        "PRAGMA busy_timeout=5000",
        "PRAGMA journal_mode=WAL",
        "CREATE TABLE IF NOT EXISTS request_quota (task_id INTEGER PRIMARY KEY, used INTEGER NOT NULL CHECK(used >= 0))",
    } {
        if _, err = db.Exec(query); err != nil {
            db.Close()
            return nil, err
        }
    }
    // Prevent other OS users from reading task request metadata.
    if err = os.Chmod(path, 0o600); err != nil {
        db.Close()
        return nil, err
    }
    existing, loaded := pool.LoadOrStore(path, db)
    if loaded {
        db.Close()
        return existing.(*sql.DB), nil
    }
    return db, nil
}

// Reserve admits one attempt, including retries. A SQLite statement
// atomically serializes reservations from Go and Python processes.
// Failed or timed-out sends are still counted: budget is a ceiling.
func Reserve(ctx context.Context, taskID int64) error {
    path, limit, enabled, err := Config()
    if err != nil { return err }
    if !enabled { return nil }
    if taskID <= 0 { return ErrScope }
    db, err := database(path)
    if err != nil { return err }
    var used int
    err = db.QueryRowContext(ctx, `
        INSERT INTO request_quota(task_id, used) VALUES(?, 1)
        ON CONFLICT(task_id) DO UPDATE SET used = request_quota.used + 1
        WHERE request_quota.used < ?
        RETURNING used`, taskID, limit).Scan(&used)
    if errors.Is(err, sql.ErrNoRows) { return ErrLimit }
    return err
}

func Used(ctx context.Context, taskID int64) (int, error) {
    path, _, enabled, err := Config()
    if err != nil { return 0, err }
    if !enabled { return 0, nil }
    db, err := database(path)
    if err != nil { return 0, err }
    var used int
    err = db.QueryRowContext(ctx,
        "SELECT used FROM request_quota WHERE task_id = ?", taskID).Scan(&used)
    if errors.Is(err, sql.ErrNoRows) { return 0, nil }
    return used, err
}
