package report

import (
	"bytes"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/kashif821/phantm/internal/storage"
)

func tuiData(findings int) *Data {
	data := &Data{
		Scan: storage.ScanSummary{
			ScanID:        "scan-1",
			TargetPath:    "/work/app",
			Timestamp:     "2026-01-02T03:04:05Z",
			FilesScanned:  4,
			TotalFindings: findings,
		},
	}
	for i := 0; i < findings; i++ {
		data.Findings = append(data.Findings, storage.FindingRecord{
			FilePath:    "main.go",
			LineNumber:  "12",
			Severity:    "HIGH",
			VulnType:    "command injection",
			Description: "unsafe exec.Command call",
		})
	}
	return data
}

func TestTUIModelRendersSummaryAndRows(t *testing.T) {
	model := newTUIModel(tuiData(2))
	if !model.hasRows || len(model.table.Rows()) != 2 {
		t.Fatalf("rows = %d, want 2", len(model.table.Rows()))
	}
	view := model.View()
	for _, expected := range []string{"Phantm Scan Report", "scan-1", "/work/app", "main.go", "HIGH", "unsafe exec.Command call", "q/esc quit"} {
		if !strings.Contains(view, expected) {
			t.Errorf("view missing %q:\n%s", expected, view)
		}
	}
}

func TestTUIModelEmptyFindings(t *testing.T) {
	model := newTUIModel(tuiData(0))
	if model.hasRows {
		t.Fatal("expected no rows")
	}
	if !strings.Contains(model.View(), "No findings recorded") {
		t.Fatalf("unexpected view:\n%s", model.View())
	}
}

func TestTUIModelHandlesQuitAndResize(t *testing.T) {
	model := newTUIModel(tuiData(1))

	next, cmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("expected quit command")
	}
	if _, ok := next.(tuiModel); !ok {
		t.Fatalf("unexpected model type %T", next)
	}

	next, _ = model.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	resized, ok := next.(tuiModel)
	if !ok {
		t.Fatalf("unexpected model type %T", next)
	}
	if resized.width != 120 || resized.height != 30 {
		t.Fatalf("size = %dx%d, want 120x30", resized.width, resized.height)
	}
	cols := resized.table.Columns()
	total := 0
	for _, col := range cols {
		total += col.Width
	}
	if total > 120 {
		t.Fatalf("columns total %d exceeds width 120", total)
	}
}

func TestTUIModelMovesCursor(t *testing.T) {
	model := newTUIModel(tuiData(3))
	if model.table.Cursor() != 0 {
		t.Fatalf("initial cursor = %d", model.table.Cursor())
	}
	next, _ := model.Update(tea.KeyMsg{Type: tea.KeyDown})
	moved, ok := next.(tuiModel)
	if !ok {
		t.Fatalf("unexpected model type %T", next)
	}
	if moved.table.Cursor() != 1 {
		t.Fatalf("cursor = %d, want 1", moved.table.Cursor())
	}
}

func TestRenderFallsBackToPlainWhenNotInteractive(t *testing.T) {
	var out bytes.Buffer
	if err := Render(&out, tuiData(1), false); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(out.String(), "Phantm Scan Report") || !strings.Contains(out.String(), "main.go") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}
	if strings.Contains(out.String(), "q/esc quit") {
		t.Fatalf("plain output unexpectedly included TUI footer:\n%s", out.String())
	}
}
