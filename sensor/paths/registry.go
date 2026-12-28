// Registry data — Phase 0 scope: the Phase-1 adapter sources + discovery
// config surfaces. Windows candidates marked NEW need on-device
// verification; see docs/WINDOWS-PATHS.md.
package paths

// all is a convenience for bundles whose candidates are identical on all OSes.
func all(p ...string) map[OS][]string {
	return map[OS][]string{Darwin: p, Linux: p, Win32: p}
}

// vscodeFamilyEditors lists the VS Code-family editor app-support folders.
var vscodeFamilyEditors = []string{"Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf"}

// vscodeFamilyExtTasks builds the (editor × extension-id) task-dir matrix
// for the Roo/Cline family, including both Windows AppData variants.
func vscodeFamilyExtTasks(extIDs []string) map[OS][]string {
	out := map[OS][]string{}
	for _, editor := range vscodeFamilyEditors {
		for _, ext := range extIDs {
			tail := editor + "/User/globalStorage/" + ext + "/tasks"
			out[Darwin] = append(out[Darwin], "{appsup}/"+tail)
			out[Linux] = append(out[Linux], "{appsup}/"+tail)
			out[Win32] = append(out[Win32], "{appdata}/"+tail, "{localappdata}/"+tail)
		}
	}
	return out
}

// KnownPaths is the registry. Extend this list when adding a source adapter.
var KnownPaths = []Bundle{
	// ── Claude Code (CLI) ────────────────────────────────────────────
	{
		Slug: "claude-code.projects", Description: "Claude Code per-project session JSONL and subagent transcripts",
		Kind: JSONLDir, Candidates: all("{env:CLAUDE_CONFIG_DIR|{home}/.claude}/projects"),
	},
	{
		Slug: "claude-code.history", Description: "Claude Code flat user-prompt history",
		Kind: JSONLFile, Candidates: all("{home}/.claude/history.jsonl"),
	},
	{
		Slug: "claude-code.settings", Description: "Claude Code user settings (hooks, MCP, usage stats)",
		Kind: JSONFile,
		Candidates: map[OS][]string{
			Darwin: {"{home}/.claude.json", "{home}/.claude/settings.json"},
			Linux:  {"{home}/.claude.json", "{home}/.claude/settings.json"},
			Win32:  {"{home}/.claude.json", "{home}/.claude/settings.json"},
		},
	},
	{
		Slug: "claude-code.todos", Description: "Claude Code per-agent todo state",
		Kind: ConfigDir, Candidates: all("{home}/.claude/todos"),
	},

	// ── ChatGPT desktop ──────────────────────────────────────────────
	{
		Slug: "chatgpt-desktop.conversations", Description: "ChatGPT desktop conversation caches (legacy v1 plaintext, encrypted v2/v3 inventory)",
		Kind: ConfigDir, FullDiskAccess: true,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/com.openai.chat", "{appsup}/OpenAI/Atlas"},
			// The Linux desktop build uses the same bundle-id directory
			// under XDG config (unverified — Phase-1 spike item).
			Linux: {"{appsup}/com.openai.chat"},
			Win32: {
				"{appdata}/OpenAI/ChatGPT",
				"{localappdata}/Packages/OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0/LocalCache/Roaming/ChatGPT",
			},
		},
	},
	{
		Slug:        "chatgpt-desktop.catalog",
		Description: "ChatGPT desktop local conversation catalog (bundled Codex local_thread_catalog)",
		Kind:        SQLiteDB,
		Candidates:  all("{home}/.codex/sqlite/codex-dev.db"),
	},

	// ── Claude Desktop ───────────────────────────────────────────────
	{
		Slug: "claude-desktop.sessions", Description: "Claude desktop Code-tab session metadata",
		Kind: ConfigDir, FullDiskAccess: true,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/Claude/claude-code-sessions"},
			Linux:  {"{appsup}/Claude/claude-code-sessions"},
			Win32:  {"{appdata}/Claude/claude-code-sessions"},
		},
	},
	{
		Slug: "claude-cowork.sessions", Description: "Claude Cowork VM session store",
		Kind: ConfigDir, FullDiskAccess: true,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/Claude/local-agent-mode-sessions"},
			Linux:  {"{appsup}/Claude/local-agent-mode-sessions"},
			Win32:  {"{appdata}/Claude/local-agent-mode-sessions"},
		},
	},
	{
		Slug: "claude-desktop.config", Description: "Claude desktop MCP servers config",
		Kind: JSONFile,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/Claude/claude_desktop_config.json"},
			Linux:  {"{appsup}/Claude/claude_desktop_config.json"},
			Win32:  {"{localappdata}/AnthropicClaude/claude_desktop_config.json", "{appdata}/Claude/claude_desktop_config.json"},
		},
	},

	// ── Codex CLI + Desktop ──────────────────────────────────────────
	{
		Slug: "codex.sessions", Description: "OpenAI Codex CLI/Desktop rollout JSONL sessions plus archived sessions",
		Kind: JSONLDir, Candidates: all(
			"{env:CODEX_HOME|{home}/.codex}/sessions",
			"{env:CODEX_HOME|{home}/.codex}/archived_sessions",
		),
	},
	{
		Slug: "codex.history", Description: "Codex CLI flat prompt history",
		Kind: JSONLFile, Candidates: all("{env:CODEX_HOME|{home}/.codex}/history.jsonl"),
	},
	{
		Slug: "codex.config", Description: "Codex CLI config (MCP servers, profiles)",
		Kind: JSONFile, Candidates: all("{env:CODEX_HOME|{home}/.codex}/config.toml"),
	},

	// ── Cursor (IDE + CLI) ───────────────────────────────────────────
	{
		Slug: "cursor.aiTracking", Description: "Cursor official AI tracking DB (commits, conversations)",
		Kind: SQLiteDB, FullDiskAccess: true,
		Candidates: all("{home}/.cursor/ai-tracking/ai-code-tracking.db"),
	},
	{
		Slug: "cursor.globalStorage", Description: "Cursor IDE global state DB (composer spines + bubbleId message/tool bodies)",
		Kind: SQLiteDB, FullDiskAccess: true,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/Cursor/User/globalStorage/state.vscdb"},
			Linux:  {"{appsup}/Cursor/User/globalStorage/state.vscdb"},
			Win32:  {"{appdata}/Cursor/User/globalStorage/state.vscdb", "{localappdata}/Cursor/User/globalStorage/state.vscdb"},
		},
	},
	{
		Slug: "cursor.chats", Description: "Cursor CLI per-chat SQLite blob stores (CURSOR_CONFIG_DIR/XDG aware; Win32 avoids XDG)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {"{env:CURSOR_CONFIG_DIR|{home}/.cursor}/chats", "{env:XDG_CONFIG_HOME|{home}/.cursor}/cursor/chats"},
			Linux:  {"{env:CURSOR_CONFIG_DIR|{home}/.cursor}/chats", "{env:XDG_CONFIG_HOME|{home}/.cursor}/cursor/chats"},
			Win32:  {"{env:CURSOR_CONFIG_DIR|{home}/.cursor}/chats"},
		},
	},
	{
		Slug: "cursor.mcp", Description: "Cursor MCP server declarations",
		Kind: JSONFile, Candidates: all("{home}/.cursor/mcp.json"),
	},

	// ── OpenCode ─────────────────────────────────────────────────────
	{
		Slug: "opencode.db", Description: "OpenCode session SQLite (current storage backend; XDG_DATA_HOME/OPENCODE_DB aware)",
		Kind: SQLiteDB, Candidates: all("{env:XDG_DATA_HOME|{home}/.local/share}/opencode/opencode.db"),
	},
	{
		Slug: "opencode.storage", Description: "OpenCode legacy JSON storage (session/message/part tree)",
		Kind: ConfigDir, Candidates: all("{env:XDG_DATA_HOME|{home}/.local/share}/opencode/storage"),
	},
	{
		Slug: "opencode.config", Description: "OpenCode config (agents, MCP, permissions)",
		Kind: JSONFile,
		Candidates: map[OS][]string{
			Darwin: {"{env:XDG_CONFIG_HOME|{home}/.config}/opencode/opencode.json", "{env:XDG_CONFIG_HOME|{home}/.config}/opencode/opencode.jsonc"},
			Linux:  {"{env:XDG_CONFIG_HOME|{home}/.config}/opencode/opencode.json", "{env:XDG_CONFIG_HOME|{home}/.config}/opencode/opencode.jsonc"},
			Win32:  {"{home}/.config/opencode/opencode.json", "{appdata}/opencode/opencode.json"}, // NEW win
		},
	},

	// ── Gemini CLI ───────────────────────────────────────────────────
	{
		Slug: "gemini-cli.chats", Description: "Gemini CLI per-project chat sessions (JSON/JSONL; GEMINI_CLI_HOME aware)",
		Kind: ConfigDir, Candidates: all(
			"{env:GEMINI_CLI_HOME|{home}}/.gemini/tmp",
			"{home}/.cache/.gemini/tmp",
		),
	},
	// ── Antigravity (CLI / desktop app / IDE) ────────────────────────
	{
		Slug: "antigravity.brain", Description: "Antigravity conversation brain transcripts (CLI, desktop app, IDE, backup)",
		Kind: ConfigDir,
		Candidates: all(
			"{home}/.gemini/antigravity-cli/brain",
			"{home}/.gemini/antigravity/brain",
			"{home}/.gemini/antigravity-ide/brain",
			"{home}/.gemini/antigravity-backup/brain",
		),
	},
	{
		Slug: "gemini-cli.settings", Description: "Gemini CLI settings (MCP servers, hooks)",
		Kind: JSONFile, Candidates: all("{env:GEMINI_CLI_HOME|{home}}/.gemini/settings.json"),
	},

	// ── GitHub Copilot CLI ───────────────────────────────────────────
	{
		Slug: "copilot-cli.sessions", Description: "GitHub Copilot CLI session event logs (events.jsonl dirs + legacy flat logs; COPILOT_HOME)",
		Kind: ConfigDir, Candidates: all("{env:COPILOT_HOME|{home}/.copilot}/session-state"),
	},
	{
		Slug: "copilot-cli.mcp", Description: "GitHub Copilot CLI MCP config",
		Kind: JSONFile, Candidates: all("{home}/.copilot/mcp-config.json"),
	},

	// ── Roo / Cline family (editor × extension matrix) ───────────────
	{
		Slug: "cline-ext.tasks", Description: "Cline extension tasks (all VS Code-family editors)",
		Kind: TasksDir, FullDiskAccess: true,
		Candidates: vscodeFamilyExtTasks([]string{"saoudrizwan.claude-dev"}),
	},
	{
		Slug: "roo-ext.tasks", Description: "Roo Code extension tasks (all VS Code-family editors)",
		Kind: TasksDir, FullDiskAccess: true,
		Candidates: vscodeFamilyExtTasks([]string{
			"rooveterinaryinc.roo-cline",
			"rooveterinaryinc.roo-code",
			"rooveterinaryinc.roo-code-nightly",
		}),
	},
	{
		Slug: "cline-standalone.tasks", Description: "Standalone Cline CLI tasks",
		Kind: TasksDir, Candidates: all("{home}/.cline/data/tasks"),
	},
	{
		Slug: "kilo-ext.tasks", Description: "Kilo Code extension tasks (VS Code-family editors)",
		Kind: TasksDir, FullDiskAccess: true,
		Candidates: vscodeFamilyExtTasks([]string{"kilocode.kilo-code"}),
	},

	// ── Pi coding agent ──────────────────────────────────────────────
	{
		Slug: "pi.sessions", Description: "Pi coding-agent session transcripts (JSONL per session; PI_CODING_AGENT_DIR/PI_CODING_AGENT_SESSION_DIR aware)",
		Kind:       JSONLDir,
		Candidates: all("{env:PI_CODING_AGENT_SESSION_DIR|{env:PI_CODING_AGENT_DIR|{home}/.pi/agent}/sessions}"),
	},

	// ── oh-my-pi (omp) ───────────────────────────────────────────────
	{
		Slug: "omp.sessions", Description: "oh-my-pi (omp) session JSONL transcripts (default, profile, and XDG roots)",
		Kind: JSONLDir,
		Candidates: all(
			"{env:PI_CODING_AGENT_DIR|{home}/.omp/agent}/sessions",
			"{env:XDG_DATA_HOME|{home}/.local/share}/omp/sessions",
		),
	},

	// ── jcode ────────────────────────────────────────────────────────
	{
		Slug: "jcode.sessions", Description: "jcode session snapshots and append-only journals",
		Kind:       ConfigDir,
		Candidates: all("{env:JCODE_HOME|{home}/.jcode}/sessions"),
	},

	// ── iFlow CLI ────────────────────────────────────────────────────
	{
		Slug: "iflow.sessions", Description: "iFlow CLI per-project session JSONL history",
		Kind:       JSONLDir,
		Candidates: all("{env:IFLOW_HOME|{home}/.iflow}/projects"),
	},

	// ── Freehand ─────────────────────────────────────────────────────
	{
		Slug: "freehand.sessions", Description: "Freehand session directories with log/journal.jsonl history",
		Kind:       ConfigDir,
		Candidates: all("{env:FREEHAND_HOME|{home}/.freehand}/sessions"),
	},

	// ── Tau ──────────────────────────────────────────────────────────
	{
		Slug: "tau.sessions", Description: "Tau per-project session JSONL transcripts and subagent sessions",
		Kind:       ConfigDir,
		Candidates: all("{env:TAU_HOME|{home}/.tau}/sessions"),
	},

	// ── Open Interpreter ─────────────────────────────────────────────
	{
		Slug: "open-interpreter.sessions", Description: "Open Interpreter rollout JSONL sessions plus archived sessions",
		Kind: JSONLDir,
		Candidates: all(
			"{env:INTERPRETER_HOME|{home}/.openinterpreter}/sessions",
			"{env:INTERPRETER_HOME|{home}/.openinterpreter}/archived_sessions",
		),
	},

	// ── MiMo Code ────────────────────────────────────────────────────
	{
		Slug: "mimo-code.db", Description: "MiMo Code SQLite session, message, and part store",
		Kind: SQLiteDB,
		Candidates: all(
			"{env:MIMOCODE_HOME|{home}/.local/share/mimocode}/data/mimocode.db",
			"{env:XDG_DATA_HOME|{home}/.local/share}/mimocode/mimocode.db",
		),
	},

	// ── Letta Code ───────────────────────────────────────────────────
	{
		Slug: "letta-code.sessions", Description: "Letta Code local-backend conversation transcripts (JSONL)",
		Kind: JSONLDir,
		Candidates: all(
			"{env:LETTA_LOCAL_BACKEND_DIR|{env:LETTA_CONFIG_DIR|{home}/.letta}/lc-local-backend}/conversations",
		),
	},

	// ── Reasonix ─────────────────────────────────────────────────────
	{
		Slug: "reasonix.sessions", Description: "Reasonix session transcripts, per-project sessions, and subagents",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {
				"{env:REASONIX_STATE_HOME|{env:REASONIX_HOME|{home}/.reasonix}}/sessions",
				"{env:REASONIX_STATE_HOME|{env:REASONIX_HOME|{home}/.reasonix}}/projects",
			},
			Linux: {
				"{env:REASONIX_STATE_HOME|{env:REASONIX_HOME|{home}/.reasonix}}/sessions",
				"{env:REASONIX_STATE_HOME|{env:REASONIX_HOME|{home}/.reasonix}}/projects",
			},
			Win32: {
				"{env:REASONIX_STATE_HOME|{env:REASONIX_HOME|{appdata}/reasonix}}/sessions",
				"{env:REASONIX_STATE_HOME|{env:REASONIX_HOME|{appdata}/reasonix}}/projects",
			},
		},
	},

	// ── DeepSeek Harness ─────────────────────────────────────────────
	{
		Slug: "deepseek-harness.sessions", Description: "DeepSeek Harness session logs (per-project/session JSONL and Zstandard directories)",
		Kind: ConfigDir, Candidates: all("{env:DSH_HOME|{home}/.dsh}/sessions"),
	},

	// ── Paseo ────────────────────────────────────────────────────────
	{
		Slug: "paseo.db", Description: "Paseo daemon SQLite store (agent records, timelines, subagent scopes)",
		Kind: SQLiteDB, Candidates: all("{env:PASEO_HOME|{home}/.paseo}/paseo.db"),
	},

	// ── MiniMax Code ─────────────────────────────────────────────────
	{
		Slug: "minimax.sessions", Description: "MiniMax Code v2 session history (dated session dirs with canonical messages.jsonl; legacy mavis root fallback)",
		Kind: ConfigDir,
		Candidates: all(
			"{env:MINIMAX_DATA_DIR|{env:MAVIS_DATA_DIR|{home}/.minimax}}/v2/sessions",
			"{home}/.mavis/v2/sessions",
		),
	},

	// ── Trae CLI ─────────────────────────────────────────────────────
	{
		Slug: "trae.sessions", Description: "Trae CLI (traex) rollout JSONL sessions plus archived sessions",
		Kind: JSONLDir,
		Candidates: all(
			"{env:TRAECLI_HOME|{env:TRAE_HOME|{home}/.trae}/cli}/sessions",
			"{env:TRAECLI_HOME|{env:TRAE_HOME|{home}/.trae}/cli}/archived_sessions",
		),
	},

	// ── CodeWhale ────────────────────────────────────────────────────
	{
		Slug: "codewhale.sessions", Description: "CodeWhale session transcripts (current home plus legacy DeepSeek root)",
		Kind: ConfigDir,
		Candidates: all(
			"{env:CODEWHALE_HOME|{home}/.codewhale}/sessions",
			"{home}/.deepseek/sessions",
		),
	},

	// ── Devin CLI ────────────────────────────────────────────────────
	{
		Slug: "devin.cli", Description: "Devin CLI session store directory (sessions.db and file-backed sessions/)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {
				"{env:DEVIN_SESSIONS_DIR|{env:DEVIN_DATA_DIR|{env:XDG_DATA_HOME|{home}/.local/share}/devin}}/cli",
				"{home}/Library/Application Support/devin/cli",
			},
			Linux: {
				"{env:DEVIN_SESSIONS_DIR|{env:DEVIN_DATA_DIR|{env:XDG_DATA_HOME|{home}/.local/share}/devin}}/cli",
				"{env:DEVIN_SESSIONS_DIR|{env:DEVIN_DATA_DIR|{env:XDG_CONFIG_HOME|{home}/.config}/devin}}/cli",
				"{env:DEVIN_SESSIONS_DIR|{env:DEVIN_DATA_DIR|{home}/devin}}/cli",
			},
			Win32: {"{env:DEVIN_SESSIONS_DIR|{env:DEVIN_DATA_DIR|{appdata}/devin}}/cli"},
		},
	},

	// ── Junie (JetBrains) ────────────────────────────────────────────
	{
		Slug: "junie.sessions", Description: "Junie CLI session event logs (events.jsonl per session plus index.jsonl)",
		Kind:       ConfigDir,
		Candidates: all("{env:JUNIE_HOME|{home}/.junie}/sessions"),
	},

	// ── Auggie (Augment Code CLI) ────────────────────────────────────
	{
		Slug: "auggie.sessions-v2", Description: "Auggie 1.x session transcripts (Pi-format JSONL tree per session)",
		Kind:       JSONLDir,
		Candidates: all("{env:AUGGIE_CODING_AGENT_DIR|{env:AUGMENT_HOME|{home}/.augment}}/sessions-v2"),
	},
	{
		Slug: "auggie.sessions", Description: "Auggie 0.x legacy conversation sessions (JSON per session)",
		Kind:       ConfigDir,
		Candidates: all("{env:AUGMENT_HOME|{home}/.augment}/sessions"),
	},

	// ── Factory Droid ────────────────────────────────────────────────
	{
		Slug: "factory-droid.sessions", Description: "Factory Droid session transcripts (JSONL per session with sibling settings.json usage)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {"{env:FACTORY_HOME|{env:FACTORY_HOME_OVERRIDE|{home}}/.factory}/sessions"},
			Linux:  {"{env:FACTORY_HOME|{env:FACTORY_HOME_OVERRIDE|{home}}/.factory}/sessions"},
			Win32:  {"{env:FACTORY_HOME|{env:FACTORY_HOME_OVERRIDE|{home}}/.factory}/sessions"},
		},
	},

	// ── Kimi Code CLI ────────────────────────────────────────────────
	{
		Slug: "kimi-code.state", Description: "Kimi Code CLI state directory (session state.json metadata and per-agent wire.jsonl journals)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {"{env:KIMI_CODE_HOME|{home}/.kimi-code}"},
			Linux:  {"{env:KIMI_CODE_HOME|{home}/.kimi-code}"},
			Win32:  {"{env:KIMI_CODE_HOME|{home}/.kimi-code}"},
		},
	},

	// ── Qoder CLI ────────────────────────────────────────────────────
	{
		Slug: "qoder.projects", Description: "Qoder CLI per-project session JSONL transcripts",
		Kind:       JSONLDir,
		Candidates: all("{env:QODER_CONFIG_DIR|{home}/.qoder}/projects"),
	},

	// ── CodeBuddy Code ───────────────────────────────────────────────
	{
		Slug: "codebuddy.projects", Description: "CodeBuddy Code per-project session JSONL transcripts (including subagents)",
		Kind:       JSONLDir,
		Candidates: all("{env:CODEBUDDY_CONFIG_DIR|{home}/.codebuddy}/projects"),
	},

	// ── Mistral Vibe ─────────────────────────────────────────────────
	{
		Slug: "vibe.sessions", Description: "Mistral Vibe session logs (meta.json + messages.jsonl per session)",
		Kind:       ConfigDir,
		Candidates: all("{env:VIBE_SESSION_LOGGING__SAVE_DIR|{env:VIBE_HOME|{home}/.vibe}/logs/session}"),
	},

	// ── ZCode ─────────────────────────────────────────────────────────
	{
		Slug: "zcode.db", Description: "ZCode CLI session SQLite (session/message/part/tool_usage/model_usage)",
		Kind:       SQLiteDB,
		Candidates: all("{env:ZCODE_SESSION_DB_PATH|{env:ZCODE_SESSION_DB|{home}/.zcode/cli/db/db.sqlite}}"),
	},

	// ── Hermes Agent ─────────────────────────────────────────────────
	{
		Slug: "hermes.home", Description: "Hermes Agent home (state.db, sessions/diverts/legacy JSON, profiles)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {
				"{env:HERMES_HOME|{home}/.hermes}",
				"{home}/.hermes{env:HERMES_DATA_DIR_SUFFIX}",
			},
			Linux: {
				"{env:HERMES_HOME|{home}/.hermes}",
				"{home}/.hermes{env:HERMES_DATA_DIR_SUFFIX}",
			},
			Win32: {
				"{env:HERMES_HOME|{localappdata}/hermes}",
				"{env:HERMES_HOME|{home}/.hermes}",
				"{localappdata}/hermes{env:HERMES_DATA_DIR_SUFFIX}",
				"{home}/.hermes{env:HERMES_DATA_DIR_SUFFIX}",
			},
		},
	},

	// ── Windsurf / Cascade ───────────────────────────────────────────
	{
		Slug: "windsurf.transcripts", Description: "Windsurf Cascade JSONL transcripts (post_cascade_response_with_transcript hook)",
		Kind: ConfigDir,
		Candidates: all(
			"{home}/.windsurf/transcripts",
			"{home}/.codeium/windsurf/transcripts",
		),
	},

	// ── Muse Code ────────────────────────────────────────────────────
	{
		Slug: "muse.sessions", Description: "Muse Code session event logs (YYYY/MM/DD/<session-id>/session.jsonl plus subagent logs)",
		Kind:       ConfigDir,
		Candidates: all("{env:MUSE_SESSIONS_DIR|{env:XDG_DATA_HOME|{home}/.local/share}/muse/sessions}"),
	},

	// ── Grok Build ───────────────────────────────────────────────────
	{
		Slug: "grok.sessions", Description: "Grok Build native sessions (summary.json, chat_history.jsonl, usage.json, subagent metadata)",
		Kind:       ConfigDir,
		Candidates: all("{env:GROK_HOME|{home}/.grok}/sessions"),
	},
	{
		Slug: "grok.agent-host", Description: "Grok Build unified agent-host session SQLite stores",
		Kind:       ConfigDir,
		Candidates: all("{env:GROK_HOME|{home}/.grok}/agent-host/sessions"),
	},

	// ── OpenClaw ─────────────────────────────────────────────────────
	{
		Slug: "openclaw.state", Description: "OpenClaw state directory (per-agent SQLite transcripts, legacy sessions, and archived JSONL)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {"{env:OPENCLAW_STATE_DIR|{env:OPENCLAW_HOME|{home}}/.openclaw}", "{home}/.clawdbot"},
			Linux:  {"{env:OPENCLAW_STATE_DIR|{env:OPENCLAW_HOME|{home}}/.openclaw}", "{home}/.clawdbot"},
			Win32:  {"{env:OPENCLAW_STATE_DIR|{env:OPENCLAW_HOME|{home}}/.openclaw}", "{home}/.clawdbot"},
		},
	},

	// ── Crush ────────────────────────────────────────────────────────
	{
		Slug: "crush.projects", Description: "Crush project registry (projects.json mapping projects to per-project crush.db stores)",
		Kind: JSONFile,
		Candidates: map[OS][]string{
			Darwin: {"{env:CRUSH_GLOBAL_DATA|{env:XDG_DATA_HOME|{home}/.local/share}/crush}/projects.json"},
			Linux:  {"{env:CRUSH_GLOBAL_DATA|{env:XDG_DATA_HOME|{home}/.local/share}/crush}/projects.json"},
			Win32:  {"{env:CRUSH_GLOBAL_DATA|{localappdata}/crush}/projects.json"},
		},
	},

	// ── Goose (Block) ────────────────────────────────────────────────
	{
		Slug:        "goose.sessions",
		Description: "Goose session store (sessions.db + legacy per-session JSONL; GOOSE_PATH_ROOT/XDG_DATA_HOME aware)",
		Kind:        ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {
				"{env:XDG_DATA_HOME|{home}/.local/share}/goose/sessions",
				"{env:GOOSE_PATH_ROOT|{home}/.local/share/goose}/data/sessions",
			},
			Linux: {
				"{env:XDG_DATA_HOME|{home}/.local/share}/goose/sessions",
				"{env:GOOSE_PATH_ROOT|{home}/.local/share/goose}/data/sessions",
			},
			Win32: {
				"{env:GOOSE_PATH_ROOT|{appdata}/Block/goose}/data/sessions",
			},
		},
	},

	// ── Zed (agent panel threads) ────────────────────────────────────
	{
		Slug: "zed.threads", Description: "Zed agent-panel threads SQLite (zstd-compressed thread JSON)",
		Kind: SQLiteDB,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/Zed/threads/threads.db"},
			Linux:  {"{home}/.local/share/zed/threads/threads.db"},
			Win32:  {"{localappdata}/Zed/threads/threads.db"},
		},
	},

	// ── Qwen Code / Kiro / OpenHands ─────────────────────────────────
	{
		Slug: "qwen-code.chats", Description: "Qwen Code ChatRecord JSONL (projects chats/archive/subagents + legacy tmp; QWEN_HOME)",
		Kind: ConfigDir, Candidates: all(
			"{env:QWEN_HOME|{home}/.qwen}/projects",
			"{env:QWEN_HOME|{home}/.qwen}/tmp",
		),
	},
	{
		Slug: "kiro.sessions", Description: "Kiro IDE per-workspace chat sessions + sibling execution logs",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {"{appsup}/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions"},
			Linux: {
				"{appsup}/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions",
				"{appsup}/kiro/User/globalStorage/kiro.kiroagent/workspace-sessions",
				"{home}/.kiro-server/data/User/globalStorage/kiro.kiroagent/workspace-sessions",
			},
			Win32: {"{appdata}/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions"},
		},
	},
	{
		Slug: "openhands.conversations", Description: "OpenHands conversations (events/*.json action/observation/metric streams)",
		Kind: ConfigDir, Candidates: all("{home}/.openhands/conversations"),
	},

	// ── Continue / Amp / LM Studio ───────────────────────────────────
	{
		Slug: "continue.sessions", Description: "Continue chat sessions (per-session JSON + index; CONTINUE_GLOBAL_DIR override)",
		Kind: ConfigDir, Candidates: all("{env:CONTINUE_GLOBAL_DIR|{home}/.continue}/sessions"),
	},
	{
		Slug: "amp.threads", Description: "Amp local thread JSON store (T-<uuid>.json, AMP_THREADS_DIR/XDG roots)",
		Kind: ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {"{env:AMP_THREADS_DIR|{env:XDG_DATA_HOME|{home}/.local/share}/amp/threads}"},
			Linux:  {"{env:AMP_THREADS_DIR|{env:XDG_DATA_HOME|{home}/.local/share}/amp/threads}"},
			Win32: {
				"{env:AMP_THREADS_DIR|{localappdata}/amp/threads}",
				"{env:AMP_THREADS_DIR|{appdata}/amp/threads}",
			},
		},
	},
	{
		Slug: "lmstudio.conversations", Description: "LM Studio local chat conversations",
		Kind: ConfigDir, Candidates: all("{home}/.lmstudio/conversations", "{home}/.cache/lm-studio/conversations"),
	},

	// ── VS Code family (Copilot Chat) ────────────────────────────────
	{
		Slug:        "vscode.workspaceStorage",
		Description: "VS Code-family per-workspace/global chat sessions (Copilot chatSessions, empty-window/transferred, transcripts; host env overrides)",
		Kind:        ConfigDir,
		Candidates: map[OS][]string{
			Darwin: {
				"{env:VSCODE_APPDATA|{appsup}}/Code/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{appsup}}/Code - Insiders/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{appsup}}/VSCodium/User/workspaceStorage",
				"{env:VSCODE_AGENT_FOLDER|{home}/.vscode-server}/data/User/workspaceStorage",
			},
			Linux: {
				"{env:VSCODE_AGENT_FOLDER|{home}/.vscode-server}/data/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{env:XDG_CONFIG_HOME|{appsup}}}/Code/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{env:XDG_CONFIG_HOME|{appsup}}}/Code - Insiders/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{env:XDG_CONFIG_HOME|{appsup}}}/VSCodium/User/workspaceStorage",
			},
			Win32: {
				"{env:VSCODE_APPDATA|{appdata}}/Code/User/workspaceStorage",
				"{localappdata}/Code/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{appdata}}/Code - Insiders/User/workspaceStorage",
				"{env:VSCODE_APPDATA|{appdata}}/VSCodium/User/workspaceStorage",
				"{env:VSCODE_AGENT_FOLDER|{home}/.vscode-server}/data/User/workspaceStorage",
			},
		},
	},

	// ── Aider (opt-in analytics log) ─────────────────────────────────
	{
		Slug: "aider.analytics", Description: "Aider opt-in analytics JSONL (lifecycle, message_send, command_run)",
		Kind: JSONLFile, Candidates: all("{env:AIDER_ANALYTICS_LOG|{home}/.aider/analytics.jsonl}"),
	},

	// ── Warp terminal (agent mode) ───────────────────────────────────
	{
		Slug: "warp.sqlite", Description: "Warp terminal SQLite (agent_conversations, ai_queries, blocks)",
		Kind: SQLiteDB, FullDiskAccess: true,
		Candidates: map[OS][]string{
			Darwin: {
				"{home}/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-Stable/warp.sqlite",
				"{home}/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp/warp.sqlite",
				"{home}/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-Preview/warp.sqlite",
				"{home}/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-Dev/warp.sqlite",
				"{home}/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-Local/warp.sqlite",
				"{home}/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.WarpOss/warp.sqlite",
				"{appsup}/dev.warp.Warp-Stable/warp.sqlite",
				"{appsup}/dev.warp.Warp/warp.sqlite",
				"{appsup}/dev.warp.Warp-Preview/warp.sqlite",
				"{appsup}/dev.warp.Warp-Dev/warp.sqlite",
				"{appsup}/dev.warp.Warp-Local/warp.sqlite",
				"{appsup}/dev.warp.WarpOss/warp.sqlite",
			},
			Linux: {
				"{home}/.local/state/warp-terminal/warp.sqlite",
				"{home}/.local/state/warp-terminal-preview/warp.sqlite",
				"{home}/.local/state/warp-terminal-dev/warp.sqlite",
				"{home}/.local/state/warp-terminal-local/warp.sqlite",
				"{home}/.local/state/warp-oss/warp.sqlite",
				"{appsup}/warp/warp.sqlite",
			},
			Win32: {
				"{localappdata}/warp/Warp/data/warp.sqlite",
				"{localappdata}/warp/WarpPreview/data/warp.sqlite",
				"{localappdata}/warp/WarpDev/data/warp.sqlite",
				"{localappdata}/warp/WarpLocal/data/warp.sqlite",
				"{localappdata}/warp/WarpOss/data/warp.sqlite",
				"{localappdata}/warp/warp.sqlite",
			},
		},
	},

	// ── Credential homes (token-scan surface, metadata only) ─────────
	{
		Slug: "credentials.aws", Description: "AWS shared credentials file (existence + permissions only)",
		Kind: ConfigDir, Candidates: all("{home}/.aws"),
	},
	{
		Slug: "credentials.ssh", Description: "SSH key directory (existence + permissions only)",
		Kind: ConfigDir, Candidates: all("{home}/.ssh"),
	},
	{
		Slug: "credentials.npm", Description: "npm auth config (existence + permissions only)",
		Kind: JSONFile, Candidates: all("{home}/.npmrc"),
	},
}
