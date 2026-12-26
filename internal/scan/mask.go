package scan

import "bytes"

type maskConfig struct {
	lineComments     []string
	blockComments    [][2]string
	quotes           []byte
	tripleQuotes     bool
	preserveBacktick bool
}

func maskConfigFor(language string) maskConfig {
	switch language {
	case "python":
		return maskConfig{
			lineComments: []string{"#"},
			quotes:       []byte{'\'', '"'},
			tripleQuotes: true,
		}
	case "javascript", "typescript":
		return maskConfig{
			lineComments:  []string{"//"},
			blockComments: [][2]string{{"/*", "*/"}},
			quotes:        []byte{'\'', '"', '`'},
		}
	case "java":
		return maskConfig{
			lineComments:  []string{"//"},
			blockComments: [][2]string{{"/*", "*/"}},
			quotes:        []byte{'\'', '"'},
			tripleQuotes:  true,
		}
	case "ruby":
		return maskConfig{
			lineComments:     []string{"#"},
			quotes:           []byte{'\'', '"', '`'},
			preserveBacktick: true,
		}
	case "php":
		return maskConfig{
			lineComments:     []string{"//", "#"},
			blockComments:    [][2]string{{"/*", "*/"}},
			quotes:           []byte{'\'', '"', '`'},
			preserveBacktick: true,
		}
	case "csharp":
		return maskConfig{
			lineComments:  []string{"//"},
			blockComments: [][2]string{{"/*", "*/"}},
			quotes:        []byte{'\'', '"'},
			tripleQuotes:  true,
		}
	default:
		return maskConfig{}
	}
}

// maskSource returns a copy of source with comments (and, unless keepStrings is
// set, string literals) replaced by spaces. Byte offsets and newlines are kept
// intact so parser matches can be mapped back to the original source.
func maskSource(source []byte, cfg maskConfig, keepStrings bool) []byte {
	out := make([]byte, len(source))
	for i := 0; i < len(source); {
		if start, ok := blockCommentAt(source, i, cfg.blockComments); ok {
			end := len(source)
			if closeIdx := bytes.Index(source[i+start:], []byte(cfg.blockComments[blockCommentIndex(source, i, cfg.blockComments)][1])); closeIdx >= 0 {
				end = i + start + closeIdx + len(cfg.blockComments[blockCommentIndex(source, i, cfg.blockComments)][1])
			}
			blankRange(out, source, i, end)
			i = end
			continue
		}
		if (len(cfg.lineComments) > 0) && lineCommentAt(source, i, cfg.lineComments) {
			end := i
			for end < len(source) && source[end] != '\n' && source[end] != '\r' {
				end++
			}
			blankRange(out, source, i, end)
			i = end
			continue
		}
		if len(cfg.quotes) > 0 && bytes.IndexByte(cfg.quotes, source[i]) >= 0 {
			delim := 1
			if cfg.tripleQuotes && i+2 < len(source) && source[i+1] == source[i] && source[i+2] == source[i] {
				delim = 3
			}
			multiline := delim == 3 || source[i] == '`'
			end := scanStringEnd(source, i, delim, multiline)
			if keepStrings {
				copy(out[i:end], source[i:end])
			} else {
				blankRange(out, source, i, end)
				if cfg.preserveBacktick && source[i] == '`' {
					out[i] = '`'
					if end-1 > i && end <= len(source) && source[end-1] == '`' {
						out[end-1] = '`'
					}
				}
			}
			i = end
			continue
		}
		out[i] = source[i]
		i++
	}
	return out
}

func blankRange(out, source []byte, start, end int) {
	for i := start; i < end && i < len(source); i++ {
		switch source[i] {
		case '\n', '\r':
			out[i] = source[i]
		default:
			out[i] = ' '
		}
	}
}

func scanStringEnd(source []byte, start, delim int, multiline bool) int {
	i := start + delim
	for i < len(source) {
		if source[i] == '\\' && i+1 < len(source) {
			i += 2
			continue
		}
		if delim == 3 {
			if i+2 < len(source) && source[i] == source[start] && source[i+1] == source[start] && source[i+2] == source[start] {
				return i + 3
			}
		} else if source[i] == source[start] {
			return i + 1
		}
		if !multiline && (source[i] == '\n' || source[i] == '\r') {
			return i
		}
		i++
	}
	return len(source)
}

func lineCommentAt(source []byte, i int, comments []string) bool {
	for _, comment := range comments {
		if len(comment) > 0 && bytes.HasPrefix(source[i:], []byte(comment)) {
			return true
		}
	}
	return false
}

func blockCommentAt(source []byte, i int, comments [][2]string) (int, bool) {
	for _, comment := range comments {
		if len(comment[0]) > 0 && bytes.HasPrefix(source[i:], []byte(comment[0])) {
			return len(comment[0]), true
		}
	}
	return 0, false
}

func blockCommentIndex(source []byte, i int, comments [][2]string) int {
	for idx, comment := range comments {
		if len(comment[0]) > 0 && bytes.HasPrefix(source[i:], []byte(comment[0])) {
			return idx
		}
	}
	return 0
}
