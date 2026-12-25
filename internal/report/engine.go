package report

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/storage"
)

var ErrCorrupted = errors.New("report data is corrupted or empty")

type Data struct {
	Scan     storage.ScanSummary
	Findings []storage.FindingRecord
}

func LoadLatest() (*Data, error) {
	path, err := config.DBFile()
	if err != nil {
		return nil, err
	}
	return LoadFrom(path, "")
}

func Load(scanID string) (*Data, error) {
	path, err := config.DBFile()
	if err != nil {
		return nil, err
	}
	return LoadFrom(path, scanID)
}

// LoadFrom reads the latest scan, or a specific scan ID, from a database path.
// A missing database or an empty history returns (nil, nil).
func LoadFrom(path, scanID string) (*Data, error) {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	if err := storage.DatabasePermissions(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	store, err := storage.Open(path)
	if err != nil {
		return nil, err
	}
	defer store.Close()

	var scan *storage.ScanSummary
	if scanID == "" {
		scans, err := store.RecentScans(1)
		if err != nil {
			return nil, err
		}
		if len(scans) == 0 {
			return nil, nil
		}
		scan = &scans[0]
	} else {
		scan, err = store.ScanByID(scanID)
		if err != nil {
			return nil, err
		}
	}

	if scan == nil || scan.ScanID == "" || scan.TargetPath == "" {
		return nil, ErrCorrupted
	}
	findings, err := store.FindingsForScan(scan.ScanID)
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	return &Data{Scan: *scan, Findings: findings}, nil
}
