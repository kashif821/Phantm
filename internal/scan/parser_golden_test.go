package scan

import (
	"encoding/json"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/kashif821/phantm/internal/policy"
)

type goldenBlock struct {
	Line      int    `json:"line"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Enclosing string `json:"enclosing"`
	Snippet   string `json:"snippet"`
}

var updateGolden = flag.Bool("update-parser-golden", false, "rewrite parser golden files")

func TestParserGoldenFixtures(t *testing.T) {
	root := filepath.Join("testdata", "parsers")
	var sourceFiles []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if _, ok := policy.LanguageForPath(path); ok {
			sourceFiles = append(sourceFiles, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk fixtures: %v", err)
	}
	if len(sourceFiles) < 7 {
		t.Fatalf("expected fixtures for every supported non-Go language, got %d", len(sourceFiles))
	}

	for _, fixture := range sourceFiles {
		fixture := fixture
		t.Run(filepath.ToSlash(fixture), func(t *testing.T) {
			dir, err := os.MkdirTemp("", "phantm-parser-golden-*")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)

			relDir, err := filepath.Rel(root, filepath.Dir(fixture))
			if err != nil {
				t.Fatal(err)
			}
			targetDir := filepath.Join(dir, relDir)
			if err := copyFixtureDir(filepath.Dir(fixture), targetDir); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(targetDir, filepath.Base(fixture))
			blocks, err := ExtractRiskyBlocksChecked(target)
			if err != nil {
				t.Fatalf("ExtractRiskyBlocksChecked: %v", err)
			}
			got := make([]goldenBlock, 0, len(blocks))
			for _, block := range blocks {
				got = append(got, goldenBlock{
					Line:      block.Line,
					StartLine: block.StartLine,
					EndLine:   block.EndLine,
					Enclosing: block.Enclosing,
					Snippet:   block.Snippet,
				})
			}
			if len(got) == 0 {
				t.Fatalf("fixture produced no risky blocks")
			}
			goldenPath := fixture + ".golden.json"
			if *updateGolden {
				data, err := json.MarshalIndent(got, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				data = append(data, '\n')
				if err := os.WriteFile(goldenPath, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden (run go test ./internal/scan -run TestParserGoldenFixtures -update-parser-golden): %v", err)
			}
			var want []goldenBlock
			if err := json.Unmarshal(data, &want); err != nil {
				t.Fatalf("decode golden: %v", err)
			}
			if len(got) != len(want) {
				t.Fatalf("blocks = %d (%+v), want %d (%+v)", len(got), got, len(want), want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("block %d = %+v, want %+v", i, got[i], want[i])
				}
			}
		})
	}
}

func copyFixtureDir(source, target string) error {
	if err := os.MkdirAll(target, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if err := copyFixtureDir(filepath.Join(source, entry.Name()), filepath.Join(target, entry.Name())); err != nil {
				return err
			}
			continue
		}
		data, err := os.ReadFile(filepath.Join(source, entry.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(target, entry.Name()), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
