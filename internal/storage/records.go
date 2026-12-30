package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/kashif821/phantm/internal/config"
)

type FindingRecord struct {
	ID          int64  `json:"id,omitempty"`
	FilePath    string `json:"file_path"`
	LineNumber  string `json:"line_number"`
	Severity    string `json:"severity"`
	VulnType    string `json:"vuln_type"`
	Description string `json:"description"`
}

type ScanSummary struct {
	ScanID        string `json:"scan_id"`
	Timestamp     string `json:"timestamp"`
	TargetPath    string `json:"target_path"`
	FilesScanned  int    `json:"files_scanned"`
	TotalFindings int    `json:"total_findings"`
}

var (
	ErrScanNotFound        = errors.New("scan not found")
	ErrInsecurePermissions = errors.New("insecure permissions")
	ErrUnauthorizedOwner   = errors.New("unauthorized database owner")
)

func newScanID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Store) CreateScanRecord(targetPath string, filesScanned int) (string, error) {
	id, err := newScanID()
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(
		"INSERT INTO scan_history (scan_id, timestamp, target_path, files_scanned) VALUES (?, ?, ?, ?)",
		id, time.Now().UTC().Format(time.RFC3339Nano), targetPath, filesScanned,
	)
	if err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) SaveFindings(scanID string, findings []FindingRecord) error {
	if len(findings) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(
		"INSERT INTO findings (scan_id, file_path, line_number, severity, vuln_type, description) VALUES (?, ?, ?, ?, ?, ?)",
	)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, finding := range findings {
		if _, err := stmt.Exec(
			scanID, finding.FilePath, finding.LineNumber, finding.Severity, finding.VulnType, finding.Description,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateScanSummary(scanID string, totalFindings int) error {
	_, err := s.db.Exec("UPDATE scan_history SET total_findings = ? WHERE scan_id = ?", totalFindings, scanID)
	return err
}

func (s *Store) RecentScans(limit int) ([]ScanSummary, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.Query(
		`SELECT scan_id, timestamp, target_path, files_scanned, total_findings
		 FROM scan_history
		 ORDER BY timestamp DESC, rowid DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scans []ScanSummary
	for rows.Next() {
		var scan ScanSummary
		if err := rows.Scan(&scan.ScanID, &scan.Timestamp, &scan.TargetPath, &scan.FilesScanned, &scan.TotalFindings); err != nil {
			return nil, err
		}
		scans = append(scans, scan)
	}
	return scans, rows.Err()
}

func (s *Store) ScanByID(scanID string) (*ScanSummary, error) {
	var scan ScanSummary
	err := s.db.QueryRow(
		`SELECT scan_id, timestamp, target_path, files_scanned, total_findings
		 FROM scan_history
		 WHERE scan_id = ?`,
		scanID,
	).Scan(&scan.ScanID, &scan.Timestamp, &scan.TargetPath, &scan.FilesScanned, &scan.TotalFindings)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrScanNotFound, scanID)
	}
	if err != nil {
		return nil, err
	}
	return &scan, nil
}

func (s *Store) FindingsForScan(scanID string) ([]FindingRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, file_path, line_number, severity, vuln_type, description
		 FROM findings
		 WHERE scan_id = ?
		 ORDER BY CASE UPPER(severity)
		   WHEN 'CRITICAL' THEN 0
		   WHEN 'HIGH' THEN 1
		   WHEN 'MEDIUM' THEN 2
		   WHEN 'LOW' THEN 3
		   ELSE 4
		 END, id`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []FindingRecord
	for rows.Next() {
		var finding FindingRecord
		var line sql.NullString
		if err := rows.Scan(
			&finding.ID, &finding.FilePath, &line, &finding.Severity, &finding.VulnType, &finding.Description,
		); err != nil {
			return nil, err
		}
		if line.Valid {
			finding.LineNumber = line.String
		}
		findings = append(findings, finding)
	}
	return findings, rows.Err()
}

func (s *Store) GetIntelCache(artifactID string, ttlHours int) (map[string]any, error) {
	var raw string
	var timestamp string
	err := s.db.QueryRow(
		"SELECT result, timestamp FROM intel_cache WHERE artifact_id = ?",
		artifactID,
	).Scan(&raw, &timestamp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	cachedAt, err := parseTimestamp(timestamp)
	if err != nil {
		if _, deleteErr := s.db.Exec("DELETE FROM intel_cache WHERE artifact_id = ?", artifactID); deleteErr != nil {
			return nil, deleteErr
		}
		return nil, nil
	}
	if time.Since(cachedAt) > time.Duration(ttlHours)*time.Hour {
		if _, err := s.db.Exec("DELETE FROM intel_cache WHERE artifact_id = ?", artifactID); err != nil {
			return nil, err
		}
		return nil, nil
	}

	var result map[string]any
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		if _, deleteErr := s.db.Exec("DELETE FROM intel_cache WHERE artifact_id = ?", artifactID); deleteErr != nil {
			return nil, deleteErr
		}
		return nil, nil
	}
	return result, nil
}

func (s *Store) SetIntelCache(artifactID, artifactType string, result map[string]any) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode intel cache entry: %w", err)
	}
	_, err = s.db.Exec(
		`INSERT INTO intel_cache (artifact_id, artifact_type, result, timestamp)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(artifact_id) DO UPDATE SET
		   artifact_type = excluded.artifact_type,
		   result = excluded.result,
		   timestamp = excluded.timestamp`,
		artifactID, artifactType, string(encoded), time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

// GetLLMCache returns a cached raw LLM response when it exists and has not
// exceeded ttl. Expired or malformed entries are removed.
func (s *Store) GetLLMCache(key string, ttl time.Duration) (string, bool, error) {
	var response string
	var timestamp string
	err := s.db.QueryRow(
		"SELECT response, timestamp FROM llm_cache WHERE cache_key = ?",
		key,
	).Scan(&response, &timestamp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	cachedAt, err := parseTimestamp(timestamp)
	if err != nil {
		if _, deleteErr := s.db.Exec("DELETE FROM llm_cache WHERE cache_key = ?", key); deleteErr != nil {
			return "", false, deleteErr
		}
		return "", false, nil
	}
	if ttl <= 0 || time.Since(cachedAt) > ttl {
		if _, err := s.db.Exec("DELETE FROM llm_cache WHERE cache_key = ?", key); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	return response, true, nil
}

// SetLLMCache stores a raw LLM response keyed by its snippet/model hash.
func (s *Store) SetLLMCache(key, response string) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_cache (cache_key, response, timestamp)
		 VALUES (?, ?, ?)
		 ON CONFLICT(cache_key) DO UPDATE SET
		   response = excluded.response,
		   timestamp = excluded.timestamp`,
		key, response, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

func parseTimestamp(value string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed, nil
	}
	return time.Parse("2006-01-02 15:04:05", value)
}

// DatabasePermissions verifies ownership and private mode on an existing database.
func DatabasePermissions(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fs.ErrNotExist
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: database path %s", config.ErrSymlink, path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w on %s; run chmod 600", ErrInsecurePermissions, path)
	}
	return checkOwner(info, path)
}
