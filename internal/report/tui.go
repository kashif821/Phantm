package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	reportTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	reportLabelStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	reportMutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
)

// Render prints a plain report unless interactive is true, in which case it
// opens the Bubble Tea viewer.
func Render(out io.Writer, data *Data, interactive bool) error {
	if !interactive || data == nil {
		return Plain(out, data)
	}
	model := newTUIModel(data)
	program := tea.NewProgram(model, tea.WithAltScreen(), tea.WithOutput(out))
	_, err := program.Run()
	return err
}

type tuiModel struct {
	data    *Data
	table   table.Model
	width   int
	height  int
	hasRows bool
}

func newTUIModel(data *Data) tuiModel {
	rows := make([]table.Row, 0, len(data.Findings))
	for _, finding := range data.Findings {
		line := cell(finding.LineNumber)
		if line == "" {
			line = "-"
		}
		rows = append(rows, table.Row{
			cell(finding.FilePath),
			line,
			strings.ToUpper(cell(finding.Severity)),
			cell(finding.VulnType),
			cell(finding.Description),
		})
	}
	tbl := table.New(
		table.WithColumns(tuiColumns(100)),
		table.WithRows(rows),
		table.WithFocused(len(rows) > 0),
		table.WithHeight(10),
		table.WithWidth(100),
	)
	styles := table.DefaultStyles()
	styles.Header = styles.Header.Bold(false).Foreground(lipgloss.Color("39"))
	styles.Selected = styles.Selected.Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57"))
	tbl.SetStyles(styles)
	return tuiModel{
		data:    data,
		table:   tbl,
		width:   100,
		height:  20,
		hasRows: len(rows) > 0,
	}
}

func (m tuiModel) Init() tea.Cmd {
	return nil
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.applySize()
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		}
	}
	if !m.hasRows {
		return m, nil
	}
	var cmd tea.Cmd
	m.table, cmd = m.table.Update(msg)
	return m, cmd
}

func (m *tuiModel) applySize() {
	width := m.width
	if width < 40 {
		width = 40
	}
	height := m.height - 11
	if height < 3 {
		height = 3
	}
	m.table.SetColumns(tuiColumns(width))
	m.table.SetWidth(width)
	m.table.SetHeight(height)
}

func (m tuiModel) View() string {
	var b strings.Builder
	b.WriteString(reportTitleStyle.Render("Phantm Scan Report"))
	b.WriteString("\n\n")

	scan := m.data.Scan
	writeField := func(label, value string) {
		b.WriteString(reportLabelStyle.Render(fmt.Sprintf("%-14s", label)))
		b.WriteString(" ")
		b.WriteString(value)
		b.WriteString("\n")
	}
	writeField("Scan ID:", cell(scan.ScanID))
	writeField("Target:", cell(scan.TargetPath))
	writeField("Timestamp:", cell(scan.Timestamp))
	writeField("Files scanned:", fmt.Sprint(scan.FilesScanned))
	writeField("Total findings:", fmt.Sprint(scan.TotalFindings))
	b.WriteString("\n")

	if m.hasRows {
		b.WriteString(m.table.View())
	} else {
		b.WriteString(reportMutedStyle.Render("No findings recorded for this scan."))
	}
	b.WriteString("\n\n")
	b.WriteString(reportMutedStyle.Render("Up/Down or j/k move   q/esc quit"))
	return b.String()
}

func tuiColumns(width int) []table.Column {
	if width < 60 {
		width = 60
	}
	fileWidth := width * 25 / 100
	if fileWidth < 14 {
		fileWidth = 14
	}
	severityWidth := 10
	lineWidth := 6
	typeWidth := width / 6
	if typeWidth < 12 {
		typeWidth = 12
	}
	if typeWidth > 24 {
		typeWidth = 24
	}
	descriptionWidth := width - fileWidth - lineWidth - severityWidth - typeWidth - 8
	if descriptionWidth < 20 {
		descriptionWidth = 20
	}
	return []table.Column{
		{Title: "File", Width: fileWidth},
		{Title: "Line", Width: lineWidth},
		{Title: "Severity", Width: severityWidth},
		{Title: "Type", Width: typeWidth},
		{Title: "Description", Width: descriptionWidth},
	}
}
