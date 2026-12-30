package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kashif821/phantm/internal/config"
	"github.com/kashif821/phantm/internal/intel"
	"github.com/kashif821/phantm/internal/llm"
	"github.com/kashif821/phantm/internal/policy"
	"github.com/kashif821/phantm/internal/storage"
	"github.com/kashif821/phantm/internal/ui"
)

const (
	ExitClean      = 0
	ExitFindings   = 1
	ExitInvalid    = 2
	ExitLLMFailure = 3
	ExitSecurity   = 4
)

type Completer interface {
	Complete(ctx context.Context, systemPrompt, userPrompt, model string) (string, error)
}

type Options struct {
	Target            string
	WorkDir           string
	Store             *storage.Store
	Settings          config.Settings
	LLM               Completer
	Out               *ui.Printer
	MaxWorkers        int
	FileFilter        FileFilter
	Rules             *policy.RuleBook
	BaselinePath      string
	FailOn            string
	MinConfidence     string
	OnlyFiles         []string
	PromptTokenBudget int
	CacheResponses    bool
	CacheTTL          time.Duration
}

type FileAuditError struct {
	File string
	Err  error
}

type Result struct {
	Target               string
	ScanID               string
	FilesScanned         int
	FilesWithRiskyBlocks int
	Tier1EarlyExits      int
	Findings             []llm.Finding
	SourceBytes          int
	SnippetBytes         int
	PromptBytes          int
	LLMFailures          []FileAuditError
	BaselineSuppressed   int
	PromptChunks         int
	LLMCacheHits         int
	ExitCode             int
}

type riskyFile struct {
	rel    string
	blocks []Block
}

type auditOutcome struct {
	findings []llm.Finding
	err      error
	cacheHit bool
}

type auditTask struct {
	rel      string
	blocks   []Block
	prompt   string
	cacheKey string
}

func ExitCodeForError(err error) int {
	if err == nil {
		return ExitClean
	}
	switch {
	case errors.Is(err, ErrSymlinkTarget),
		errors.Is(err, ErrPathEscape),
		errors.Is(err, config.ErrSymlink),
		errors.Is(err, storage.ErrInsecurePermissions),
		errors.Is(err, storage.ErrUnauthorizedOwner):
		return ExitSecurity
	case errors.Is(err, ErrInvalidTarget),
		errors.Is(err, ErrInvalidConfig),
		errors.Is(err, llm.ErrMissingAPIKey),
		errors.Is(err, llm.ErrMalformedModel),
		errors.Is(err, llm.ErrUntrustedProvider):
		return ExitInvalid
	case errors.Is(err, llm.ErrAuth),
		errors.Is(err, llm.ErrRateLimit),
		errors.Is(err, llm.ErrTimeout),
		errors.Is(err, llm.ErrNetwork),
		errors.Is(err, llm.ErrEmptyResponse),
		errors.Is(err, llm.ErrInvalidResponse),
		errors.Is(err, llm.ErrBadRequest):
		return ExitLLMFailure
	default:
		return ExitSecurity
	}
}

func Run(ctx context.Context, opts Options) (*Result, error) {
	if opts.Store == nil {
		return nil, errors.New("scan store is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Out == nil {
		opts.Out = &ui.Printer{}
	}
	workers := effectiveWorkers(opts.MaxWorkers)
	failOn, err := NormalizeFailOn(opts.FailOn)
	if err != nil {
		return nil, err
	}
	minConfidence, err := NormalizeMinConfidence(opts.MinConfidence)
	if err != nil {
		return nil, err
	}
	if err := opts.FileFilter.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	var baseline *Baseline
	if opts.BaselinePath != "" {
		baseline, err = LoadBaseline(opts.BaselinePath)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
	}

	target, err := ResolveTarget(opts.Target, opts.WorkDir)
	if err != nil {
		return nil, err
	}
	if target.IsDir {
		opts.Out.Info("Indexing directory: %s/", filepath.Base(target.Path))
	}
	files, err := FilesForTargetWithFilter(target, opts.FileFilter)
	if err != nil {
		return nil, fmt.Errorf("collect files: %w", err)
	}
	base := target.Path
	if !target.IsDir {
		base = filepath.Dir(target.Path)
	}
	if len(opts.OnlyFiles) > 0 {
		allowed := make(map[string]struct{}, len(opts.OnlyFiles))
		for _, file := range opts.OnlyFiles {
			file = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(file)), "./")
			if file != "" && file != "." {
				allowed[file] = struct{}{}
			}
		}
		filtered := files[:0]
		for _, file := range files {
			if _, ok := allowed[relativePath(base, file)]; ok {
				filtered = append(filtered, file)
			}
		}
		files = filtered
	}
	if len(files) == 0 {
		opts.Out.Warning("No scannable Go code found in %s (or other supported source languages)", filepath.Base(target.Path))
		return &Result{Target: target.Path, ExitCode: ExitClean}, nil
	}
	opts.Out.Info("Found %d valid file(s). Starting 3-tier audit...", len(files))
	sourceBytes := 0
	for _, file := range files {
		if info, statErr := os.Stat(file); statErr == nil {
			sourceBytes += int(info.Size())
		}
	}

	blocksByFile := make([][]Block, len(files))
	extractErrs := make([]error, len(files))
	runPool(len(files), workers, func(i int) {
		blocksByFile[i], extractErrs[i] = ExtractRiskyBlocksCheckedWithRules(files[i], opts.Rules)
	})

	var riskyFiles []riskyFile
	tier1Empty := 0
	snippetBytes := 0
	for i, file := range files {
		if extractErrs[i] != nil {
			if errors.Is(extractErrs[i], ErrSymlinkTarget) {
				return nil, extractErrs[i]
			}
			opts.Out.Warning("Tier 1 error for %s: %v", relativePath(base, file), extractErrs[i])
			continue
		}
		if len(blocksByFile[i]) == 0 {
			tier1Empty++
			continue
		}
		for _, block := range blocksByFile[i] {
			snippetBytes += len(block.Snippet)
		}
		riskyFiles = append(riskyFiles, riskyFile{
			rel:    relativePath(base, file),
			blocks: blocksByFile[i],
		})
	}
	if tier1Empty > 0 {
		opts.Out.Info("%d file(s) had no risky patterns (Tier 1 early exit).", tier1Empty)
	}

	result := &Result{
		Target:               target.Path,
		FilesScanned:         len(files),
		FilesWithRiskyBlocks: len(riskyFiles),
		Tier1EarlyExits:      tier1Empty,
		SourceBytes:          sourceBytes,
		SnippetBytes:         snippetBytes,
	}

	if len(riskyFiles) == 0 {
		opts.Out.Success("No risky patterns found across any scanned files.")
		scanID, err := persistScan(opts.Store, target.Path, len(files), nil)
		if err != nil {
			return nil, err
		}
		result.ScanID = scanID
		printSummary(opts.Out, result)
		return result, nil
	}

	opts.Out.Info("Tier 1 passed for %d file(s). Gathering threat intelligence...", len(riskyFiles))
	var snippets []string
	for _, rf := range riskyFiles {
		for _, block := range rf.blocks {
			snippets = append(snippets, block.Snippet)
		}
	}
	threatContext := intel.NewGatherer(opts.Store, opts.Settings).Gather(ctx, snippets)
	opts.Out.Info("Threat intelligence gathered. Dispatching to LLM...")

	completer := opts.LLM
	if completer == nil {
		completer = llm.NewClient()
	}
	model := opts.Settings.DefaultModel
	if model == "" {
		model = config.DefaultModel
	}

	var tasks []auditTask
	for _, rf := range riskyFiles {
		blocks := dedupeSnippetBlocks(rf.blocks)
		for _, chunk := range buildPromptChunks(threatContext, blocks, rf.rel, opts.PromptTokenBudget) {
			result.PromptBytes += len(systemPrompt) + len(chunk.prompt)
			tasks = append(tasks, auditTask{
				rel:      rf.rel,
				blocks:   chunk.blocks,
				prompt:   chunk.prompt,
				cacheKey: promptCacheKey(model, chunk.blocks),
			})
		}
	}
	result.PromptChunks = len(tasks)
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 24 * time.Hour
	}

	outcomes := make([]auditOutcome, len(tasks))
	runPool(len(tasks), workers, func(i int) {
		task := tasks[i]
		raw := ""
		if opts.CacheResponses && opts.Store != nil {
			if cached, ok, cacheErr := opts.Store.GetLLMCache(task.cacheKey, cacheTTL); cacheErr == nil && ok {
				raw = cached
				outcomes[i].cacheHit = true
			}
		}
		if raw == "" {
			var err error
			raw, err = completer.Complete(ctx, systemPrompt, task.prompt, model)
			if err != nil {
				outcomes[i].err = err
				return
			}
		}
		findings, err := llm.ParseFindings(raw, task.rel)
		if err != nil {
			outcomes[i].err = fmt.Errorf("parse LLM findings: %w", err)
			return
		}
		if opts.CacheResponses && opts.Store != nil && !outcomes[i].cacheHit {
			_ = opts.Store.SetLLMCache(task.cacheKey, raw)
		}
		outcomes[i].findings = findings
	})

	for i, outcome := range outcomes {
		if outcome.cacheHit {
			result.LLMCacheHits++
		}
		if outcome.err != nil {
			result.LLMFailures = append(result.LLMFailures, FileAuditError{
				File: tasks[i].rel,
				Err:  outcome.err,
			})
			opts.Out.Warning("LLM error for %s: %v", tasks[i].rel, outcome.err)
			continue
		}
		if baseline != nil {
			for _, finding := range outcome.findings {
				if baseline.Match(finding) {
					result.BaselineSuppressed++
					continue
				}
				result.Findings = append(result.Findings, finding)
			}
			continue
		}
		result.Findings = append(result.Findings, outcome.findings...)
	}

	result.ExitCode = ExitClean
	if HasFailingFinding(result.Findings, failOn, minConfidence) {
		result.ExitCode = ExitFindings
	} else if len(result.LLMFailures) > 0 {
		result.ExitCode = ExitLLMFailure
		for _, failure := range result.LLMFailures {
			if errors.Is(failure.Err, llm.ErrMissingAPIKey) ||
				errors.Is(failure.Err, llm.ErrMalformedModel) ||
				errors.Is(failure.Err, llm.ErrUntrustedProvider) {
				result.ExitCode = ExitInvalid
				break
			}
		}
	}

	scanID, err := persistScan(opts.Store, target.Path, len(files), result.Findings)
	if err != nil {
		return nil, err
	}
	result.ScanID = scanID

	if len(result.Findings) > 0 {
		opts.Out.Warning("Detected %d vulnerability(ies):", len(result.Findings))
		for _, finding := range result.Findings {
			line := "-"
			if finding.Line > 0 {
				line = strconv.Itoa(finding.Line)
			}
			opts.Out.Line(
				"  %s:%s [%s] %s - %s",
				finding.File, line, finding.Severity, finding.Type, finding.Description,
			)
		}
	} else if len(result.LLMFailures) > 0 {
		opts.Out.Error("No findings reported, but one or more LLM audits failed.")
	} else {
		opts.Out.Success("No vulnerabilities reported by the audit.")
	}

	printSummary(opts.Out, result)
	return result, nil
}

func persistScan(store *storage.Store, targetPath string, filesScanned int, findings []llm.Finding) (string, error) {
	scanID, err := store.CreateScanRecord(targetPath, filesScanned)
	if err != nil {
		return "", fmt.Errorf("create scan record: %w", err)
	}
	records := make([]storage.FindingRecord, 0, len(findings))
	for _, finding := range findings {
		line := ""
		if finding.Line > 0 {
			line = strconv.Itoa(finding.Line)
		}
		records = append(records, storage.FindingRecord{
			FilePath:    finding.File,
			LineNumber:  line,
			Severity:    finding.Severity,
			VulnType:    finding.Type,
			Description: finding.Description,
		})
	}
	if err := store.SaveFindings(scanID, records); err != nil {
		return "", fmt.Errorf("save findings: %w", err)
	}
	if err := store.UpdateScanSummary(scanID, len(findings)); err != nil {
		return "", fmt.Errorf("update scan summary: %w", err)
	}
	return scanID, nil
}

func printSummary(out *ui.Printer, result *Result) {
	out.PrintScanSummary(ui.ScanSummary{
		Target:               result.Target,
		FilesScanned:         result.FilesScanned,
		FilesWithRiskyBlocks: result.FilesWithRiskyBlocks,
		Tier1EarlyExits:      result.Tier1EarlyExits,
		Findings:             len(result.Findings),
		SourceBytes:          result.SourceBytes,
		SnippetBytes:         result.SnippetBytes,
		PromptBytes:          result.PromptBytes,
		ExitCode:             result.ExitCode,
	})
}

func effectiveWorkers(configured int) int {
	if configured > 0 {
		return configured
	}
	workers := runtime.GOMAXPROCS(0)
	if workers > 4 {
		workers = 4
	}
	if workers < 1 {
		workers = 1
	}
	return workers
}

func runPool(count, workers int, fn func(index int)) {
	if count <= 0 {
		return
	}
	if workers > count {
		workers = count
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(index int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(index)
		}(i)
	}
	wg.Wait()
}
