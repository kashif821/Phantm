package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/kashif821/phantm/internal/config"
	_ "modernc.org/sqlite"
)

type Store struct {
	db   *sql.DB
	path string
}

const schema = `
CREATE TABLE IF NOT EXISTS scan_history (
	scan_id TEXT PRIMARY KEY,
	timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
	target_path TEXT NOT NULL,
	files_scanned INTEGER NOT NULL DEFAULT 0,
	total_findings INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id TEXT NOT NULL,
	file_path TEXT NOT NULL,
	line_number TEXT,
	severity TEXT NOT NULL,
	vuln_type TEXT NOT NULL,
	description TEXT NOT NULL,
	FOREIGN KEY (scan_id) REFERENCES scan_history(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS intel_cache (
	artifact_id TEXT PRIMARY KEY,
	artifact_type TEXT NOT NULL,
	result TEXT NOT NULL,
	timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_cache (
	cache_key TEXT PRIMARY KEY,
	response TEXT NOT NULL,
	timestamp TEXT NOT NULL
);
`

func OpenDefault() (*Store, error) {
	path, err := config.DBFile()
	if err != nil {
		return nil, err
	}
	return Open(path)
}

func Open(path string) (*Store, error) {
	if err := prepareDatabaseFile(path); err != nil {
		return nil, err
	}
	if err := DatabasePermissions(path); err != nil {
		return nil, err
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}
	query := u.Query()
	query.Add("_pragma", "foreign_keys(1)")
	query.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = query.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize schema: %w", err)
	}
	return &Store{db: db, path: path}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Path() string {
	return s.path
}

func prepareDatabaseFile(path string) error {
	if path == "" {
		return errors.New("database path is empty")
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", config.ErrSymlink, path)
		}
		if info.IsDir() {
			return fmt.Errorf("database path is a directory: %s", path)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err == nil {
		if parentInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", config.ErrSymlink, parent)
		}
		if !parentInfo.IsDir() {
			return fmt.Errorf("database parent is not a directory: %s", parent)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	} else {
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return prepareDatabaseFile(path)
		}
		return err
	}
	return f.Close()
}
