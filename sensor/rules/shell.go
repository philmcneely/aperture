package rules

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ShellProjection is a bounded static view of a shell command. It never
// executes shell code and marks malformed/truncated inputs as parse-failed.
type ShellProjection struct {
	Dialect                string
	Parsed                 bool
	ParseFailed            bool
	CommandNames           []string
	PipePairs              []string
	RedirectTargets        []string
	RedirectWriteTargets   []string
	WrapperNames           []string
	HasCommandSubstitution bool
	HasBackground          bool
}

type shellTokenKind int

const (
	tokWord shellTokenKind = iota
	tokSep
	tokPipe
	tokRedirect
)

type shellToken struct {
	kind  shellTokenKind
	value string
}

type shellCommandProjection struct {
	name      string
	argv      []string
	wrappers  []string
	redirects []string
	write     []string
}

var (
	assignmentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	wrappers     = map[string]bool{
		"sudo": true, "doas": true, "pkexec": true, "env": true,
		"command": true, "nohup": true, "time": true, "timeout": true,
	}
	sudoValueFlags = map[string]bool{
		"-u": true, "-g": true, "-h": true, "-p": true, "-C": true,
		"-T": true, "-r": true, "-t": true, "-U": true, "-R": true,
	}
)

// InferShellDialect resolves explicit dialect metadata or common tool names.
func InferShellDialect(dialect, toolName string) string {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "powershell", "posix", "cmd":
		return strings.ToLower(strings.TrimSpace(dialect))
	}
	lower := strings.ToLower(toolName)
	switch {
	case strings.Contains(lower, "powershell") || lower == "pwsh" || lower == "powershell.exe":
		return "powershell"
	case strings.Contains(lower, "cmd"):
		return "cmd"
	default:
		return "posix"
	}
}

// ProjectShell statically projects a command string without executing it.
func ProjectShell(command, dialect, toolName string) ShellProjection {
	d := InferShellDialect(dialect, toolName)
	out := ShellProjection{Dialect: d}
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return out
	}
	if len(command) > 262144 {
		out.ParseFailed = true
		return out
	}
	tokens, substitution, background, failed, commentOnly := lexShell(command, d)
	out.HasCommandSubstitution = substitution
	out.HasBackground = background
	if failed {
		out.ParseFailed = true
		return out
	}
	if len(tokens) == 0 {
		if !commentOnly {
			out.ParseFailed = true
		}
		return out
	}

	var commands []shellCommandProjection
	var words []string
	var redirects []string
	var writeTargets []string
	redirectOp := ""
	malformed := false
	addUnique := func(dst []string, value string) []string {
		for _, existing := range dst {
			if existing == value {
				return dst
			}
		}
		return append(dst, value)
	}
	parseCurrent := func() (shellCommandProjection, bool) {
		if len(words) == 0 && len(redirects) == 0 {
			return shellCommandProjection{}, false
		}
		cmd := parseSimpleCommand(words, d)
		cmd.redirects = append(cmd.redirects, redirects...)
		cmd.write = append(cmd.write, writeTargets...)
		words = nil
		redirects = nil
		writeTargets = nil
		return cmd, true
	}
	pipePrev := ""
	separatorBefore := "start"
	flush := func(sep string) {
		if cmd, ok := parseCurrent(); ok {
			commands = append(commands, cmd)
			for _, w := range cmd.wrappers {
				out.WrapperNames = addUnique(out.WrapperNames, w)
			}
			for _, t := range cmd.redirects {
				out.RedirectTargets = addUnique(out.RedirectTargets, t)
			}
			for _, t := range cmd.write {
				out.RedirectWriteTargets = addUnique(out.RedirectWriteTargets, t)
			}
			if separatorBefore == "pipe" && pipePrev != "" && cmd.name != "" {
				out.PipePairs = addUnique(out.PipePairs, pipePrev+">"+cmd.name)
			}
			if cmd.name != "" {
				out.CommandNames = addUnique(out.CommandNames, cmd.name)
				pipePrev = cmd.name
			} else {
				pipePrev = ""
			}
		} else {
			// Empty segment ends pipeline continuity (e.g. trailing separator).
			pipePrev = ""
		}
		separatorBefore = sep
	}
	for _, tok := range tokens {
		switch tok.kind {
		case tokWord:
			if redirectOp != "" {
				redirects = append(redirects, tok.value)
				if redirectOp == ">" || redirectOp == ">>" {
					writeTargets = append(writeTargets, tok.value)
				}
				redirectOp = ""
				continue
			}
			words = append(words, tok.value)
		case tokRedirect:
			if redirectOp != "" {
				malformed = true
			}
			redirectOp = tok.value
		case tokPipe:
			if redirectOp != "" {
				malformed = true
			}
			flush("pipe")
		case tokSep:
			if redirectOp != "" {
				malformed = true
			}
			if tok.value == "bg" {
				out.HasBackground = true
			}
			flush(tok.value)
		}
	}
	if redirectOp != "" {
		malformed = true
	}
	if !malformed {
		flush("end")
	}
	if malformed {
		out.CommandNames = nil
		out.PipePairs = nil
		out.RedirectTargets = nil
		out.RedirectWriteTargets = nil
		out.WrapperNames = nil
		out.ParseFailed = true
		return out
	}
	sort.Strings(out.WrapperNames)
	out.Parsed = len(commands) > 0
	if !out.Parsed {
		out.ParseFailed = true
	}
	return out
}

func lexShell(command, dialect string) (tokens []shellToken, substitution, background, failed, commentOnly bool) {
	runes := []rune(command)
	var cur strings.Builder
	quote := rune(0)
	escape := false
	wordStarted := false
	onlyComments := true
	hasComment := false
	flush := func() {
		if cur.Len() > 0 || wordStarted {
			if len(tokens) >= 1024 {
				failed = true
				return
			}
			tokens = append(tokens, shellToken{kind: tokWord, value: cur.String()})
			cur.Reset()
			wordStarted = false
		}
	}
	sep := func(v string) {
		flush()
		if len(tokens) < 1024 {
			tokens = append(tokens, shellToken{kind: tokSep, value: v})
		} else {
			failed = true
		}
	}
	for i := 0; i < len(runes) && !failed; i++ {
		r := runes[i]
		if escape {
			cur.WriteRune(r)
			wordStarted = true
			escape = false
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
				continue
			}
			if r == '\\' && quote == '"' && dialect == "posix" {
				escape = true
				continue
			}
			cur.WriteRune(r)
			wordStarted = true
			continue
		}
		// Comment to end of line (POSIX only, at a word boundary).
		if r == '#' && dialect == "posix" && cur.Len() == 0 && !wordStarted {
			hasComment = true
			for i < len(runes) && runes[i] != '\n' {
				i++
			}
			if i < len(runes) && runes[i] == '\n' {
				sep(";")
			}
			continue
		}
		onlyComments = false
		switch r {
		case '\'', '"':
			quote = r
			wordStarted = true
		case '\\':
			if dialect == "posix" {
				escape = true
				wordStarted = true
			} else if dialect == "cmd" {
				escape = true
				wordStarted = true
			} else {
				cur.WriteRune(r)
				wordStarted = true
			}
		case '`':
			if dialect == "posix" {
				substitution = true
				end := -1
				for j := i + 1; j < len(runes); j++ {
					if runes[j] == '`' {
						end = j
						break
					}
				}
				if end < 0 {
					failed = true
					break
				}
				cur.WriteString("$(substitution)")
				wordStarted = true
				i = end
			} else if dialect == "powershell" {
				escape = true
				wordStarted = true
			} else {
				cur.WriteRune(r)
				wordStarted = true
			}
		case '$':
			if dialect == "posix" && i+1 < len(runes) && runes[i+1] == '(' {
				substitution = true
				depth := 1
				j := i + 2
				for ; j < len(runes); j++ {
					if runes[j] == '(' {
						depth++
					} else if runes[j] == ')' {
						depth--
						if depth == 0 {
							break
						}
					}
				}
				if depth != 0 {
					failed = true
					break
				}
				cur.WriteString("$(substitution)")
				wordStarted = true
				i = j
			} else {
				cur.WriteRune(r)
				wordStarted = true
			}
		case '|':
			flush()
			if i+1 < len(runes) && runes[i+1] == '|' {
				if len(tokens) < 1024 {
					tokens = append(tokens, shellToken{kind: tokSep, value: "or"})
				}
				i++
			} else {
				if i+1 < len(runes) && runes[i+1] == '&' {
					i++
				}
				if len(tokens) < 1024 {
					tokens = append(tokens, shellToken{kind: tokPipe})
				}
			}
		case '&':
			if i+1 < len(runes) && runes[i+1] == '&' {
				sep("and")
				i++
			} else if dialect == "powershell" {
				// PowerShell call operator: no semantic change for projection.
				if wordStarted {
					cur.WriteRune(r)
				}
			} else if dialect == "cmd" {
				sep("and")
			} else {
				sep("bg")
			}
		case ';', '\n':
			sep(";")
		case '>':
			flush()
			op := ">"
			if i+1 < len(runes) && runes[i+1] == '>' {
				op = ">>"
				i++
			} else if i+1 < len(runes) && runes[i+1] == '&' {
				// File-descriptor duplication (2>&1); target is consumed
				// as a redirect operand but is not a filesystem write.
				op = ">&"
				i++
			}
			// Drop a preceding numeric file-descriptor token (2>).
			if n := len(tokens); n > 0 && tokens[n-1].kind == tokWord {
				allDigits := tokens[n-1].value != ""
				for _, c := range tokens[n-1].value {
					if c < '0' || c > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					tokens = tokens[:n-1]
				}
			}
			if len(tokens) < 1024 {
				tokens = append(tokens, shellToken{kind: tokRedirect, value: op})
			}
		case '<':
			flush()
			op := "<"
			if i+1 < len(runes) && runes[i+1] == '<' {
				// Here-doc/here-string is not statically expanded by this
				// bounded projector; mark parse-failed for safety.
				failed = true
				break
			}
			if len(tokens) < 1024 {
				tokens = append(tokens, shellToken{kind: tokRedirect, value: op})
			}
		case '(', ')':
			// Subshell/group delimiters are boundaries; substitution was
			// already consumed above.
			if r == '(' {
				flush()
			} else {
				sep(";")
			}
		case ' ', '\t', '\r':
			flush()
		default:
			cur.WriteRune(r)
			wordStarted = true
		}
	}
	if failed {
		return nil, substitution, background, true, false
	}
	if quote != 0 || escape {
		return nil, substitution, background, true, false
	}
	flush()
	return tokens, substitution, background, false, onlyComments || (hasComment && len(tokens) == 0)
}

func parseSimpleCommand(words []string, dialect string) shellCommandProjection {
	idx := 0
	var wrappersSeen []string
	for dialect == "posix" {
		if idx < len(words) && assignmentRe.MatchString(words[idx]) {
			idx++
			continue
		}
		if idx >= len(words) {
			break
		}
		base := commandBase(words[idx])
		if !wrappers[base] {
			break
		}
		// Preserve wrapper facts and resolve the inner command where its
		// option grammar is statically clear.
		wrappersSeen = append(wrappersSeen, base)
		idx++
		if base == "env" || base == "command" {
			for idx < len(words) && (strings.HasPrefix(words[idx], "-") || assignmentRe.MatchString(words[idx])) {
				if words[idx] == "--" {
					idx++
					break
				}
				idx++
			}
			continue
		}
		if base == "timeout" {
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				idx++
			}
			if idx < len(words) {
				idx++ // duration operand
			}
			continue
		}
		if base == "sudo" || base == "doas" || base == "pkexec" {
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				flag := words[idx]
				idx++
				if flag == "--" {
					break
				}
				if sudoValueFlags[flag] && idx < len(words) {
					idx++
				}
			}
			continue
		}
		// nohup/time skip options and continue to the inner command.
		for idx < len(words) && strings.HasPrefix(words[idx], "-") {
			idx++
		}
	}
	if idx >= len(words) {
		if len(wrappersSeen) > 0 {
			return shellCommandProjection{name: wrappersSeen[len(wrappersSeen)-1], wrappers: wrappersSeen}
		}
		return shellCommandProjection{}
	}
	return shellCommandProjection{
		name:     commandBase(words[idx]),
		argv:     append([]string(nil), words[idx:]...),
		wrappers: wrappersSeen,
	}
}

func commandBase(word string) string {
	word = strings.TrimSpace(word)
	if word == "" {
		return ""
	}
	// Strip common Windows executable suffix before slash normalization.
	lower := strings.ToLower(filepath.Base(strings.ReplaceAll(word, "\\", "/")))
	lower = strings.TrimSuffix(lower, ".exe")
	return lower
}

// projectionField resolves derived shell facts lazily for rule evaluation.
func shellField(event map[string]any, field string) eventLookup {
	raw, _ := event["input"].(string)
	dialect, _ := event["commandDialect"].(string)
	toolName, _ := event["toolName"].(string)
	p := ProjectShell(raw, dialect, toolName)
	switch field {
	case "shell.parsed":
		return eventLookup{value: p.Parsed, exists: true}
	case "shell.parseFailed":
		return eventLookup{value: p.ParseFailed, exists: true}
	case "shell.commandNames":
		return eventLookup{value: p.CommandNames, exists: true}
	case "shell.pipePairs":
		return eventLookup{value: p.PipePairs, exists: true}
	case "shell.redirectTargets":
		return eventLookup{value: p.RedirectTargets, exists: true}
	case "shell.redirectWriteTargets":
		return eventLookup{value: p.RedirectWriteTargets, exists: true}
	case "shell.wrapperNames":
		return eventLookup{value: p.WrapperNames, exists: true}
	case "shell.hasCommandSubstitution":
		return eventLookup{value: p.HasCommandSubstitution, exists: true}
	case "shell.hasBackground":
		return eventLookup{value: p.HasBackground, exists: true}
	default:
		return eventLookup{}
	}
}
