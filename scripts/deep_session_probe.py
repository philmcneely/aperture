#!/usr/bin/env python3
"""Bounded local-model deep-session probe for path/session verification.

Starts the keyless model stub on loopback, runs a tiny prompt through each
installed CLI with an isolated HOME, snapshots the resulting store, and asks
the sensor to parse paths/sessions/timeline against that snapshot. All install,
CLI, and parse failures are non-fatal warnings recorded in a structured report.

The report contains counts, slugs, version strings, and generic blocker
categories only. It never records prompts, completions, transcripts, raw
paths, tokens, or raw CLI stderr/stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from probe_model_stub import StubServer  # noqa: E402

PROMPT = "Aperture probe: reply with the single word OK."
VERSION_RE = re.compile(r"v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9._-]+)?")
MAX_CAPTURE = 4000

REMOVED_ENV = (
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "OPENAI_ORG_ID",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GEMINI_BASE_URL",
    "GOOGLE_VERTEX_BASE_URL",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "XAI_API_KEY",
    "MISTRAL_API_KEY",
    "META_API_KEY",
    "MODEL_API_KEY",
    "DEEPSEEK_API_KEY",
    "MOONSHOT_API_KEY",
    "KIMI_API_KEY",
    "MINIMAX_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_ENDPOINT",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    # Host path overrides must not escape the isolated probe home.
    "CODEX_HOME",
    "INTERPRETER_HOME",
    "CLAUDE_CONFIG_DIR",
    "GEMINI_CLI_HOME",
    "COPILOT_HOME",
    "CONTINUE_GLOBAL_DIR",
    "AMP_THREADS_DIR",
    "AIDER_ANALYTICS_LOG",
    "CURSOR_CONFIG_DIR",
    "OPENCODE_DB",
    "OPENCODE_CHANNEL",
    "OPENCODE_DISABLE_CHANNEL_DB",
    "VSCODE_APPDATA",
    "VSCODE_AGENT_FOLDER",
    "GOOSE_PATH_ROOT",
    "QWEN_HOME",
    "MIMOCODE_HOME",
    "MIMOCODE_DB",
    "PI_CODING_AGENT_DIR",
    "PI_CODING_AGENT_SESSION_DIR",
    "LETTA_CONFIG_DIR",
    "LETTA_LOCAL_BACKEND_DIR",
    "REASONIX_HOME",
    "REASONIX_STATE_HOME",
    "MINIMAX_DATA_DIR",
    "MAVIS_DATA_DIR",
    "MINIMAX_PROFILE",
    "JCODE_HOME",
    "IFLOW_HOME",
    "AUGMENT_HOME",
    "AUGGIE_CODING_AGENT_DIR",
    "CODEBUDDY_CONFIG_DIR",
    "DEVIN_DATA_DIR",
    "DEVIN_SESSIONS_DIR",
    "FACTORY_HOME",
    "FACTORY_HOME_OVERRIDE",
    "HERMES_DATA_DIR_SUFFIX",
    "KIMI_CODE_HOME",
    "MUSE_SESSIONS_DIR",
    "QODER_CONFIG_DIR",
    "VIBE_HOME",
    "VIBE_SESSION_LOGGING__SAVE_DIR",
    "ZCODE_SESSION_DB_PATH",
    "ZCODE_SESSION_DB",
    "GROK_HOME",
    "CRUSH_GLOBAL_DATA",
    "TAU_HOME",
    "HERMES_HOME",
    "OPENCLAW_STATE_DIR",
    "OPENCLAW_HOME",
    "DSH_HOME",
    "PASEO_HOME",
    "TRAECLI_HOME",
    "TRAE_HOME",
    "JUNIE_HOME",
    "FREEHAND_HOME",
    "CODEWHALE_HOME",
)


@dataclass
class Profile:
    surface: str
    binary: str | tuple[str, ...]
    args: list[str]
    version_args: list[str] = field(default_factory=lambda: ["--version"])
    prepare: Callable[[Path, str], None] | None = None
    env: Callable[[str], dict[str, str]] | None = None
    timeout: int = 45


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_json(path: Path, payload: dict) -> None:
    write_text(path, json.dumps(payload, indent=2) + "\n")


def xdg_env(stub: str) -> dict[str, str]:
    return {}


def _opencode_prepare(home: Path, stub: str) -> None:
    config = {
        "$schema": "https://opencode.ai/config.json",
        "model": "openai/local-probe",
        "provider": {
            "openai": {
                "npm": "@ai-sdk/openai",
                "options": {"baseURL": stub + "/v1", "apiKey": "local-probe-key"},
                "models": {"local-probe": {"name": "local-probe"}},
            }
        },
    }
    write_json(home / ".config" / "opencode" / "opencode.json", config)
    write_json(home / "AppData" / "Roaming" / "opencode" / "opencode.json", config)


def _opencode_env(stub: str) -> dict[str, str]:
    return {
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_DISABLE_MODELS_FETCH": "true",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
        "OPENCODE_DISABLE_SHARE": "true",
    }


def _claude_prepare(home: Path, stub: str) -> None:
    config = {"hasCompletedOnboarding": True, "theme": "dark"}
    write_json(home / ".claude" / "settings.json", config)
    write_json(home / ".claude.json", config)


def _claude_env(stub: str) -> dict[str, str]:
    return {
        "ANTHROPIC_BASE_URL": stub,
        "ANTHROPIC_AUTH_TOKEN": "local-probe-key",
        "ANTHROPIC_API_KEY": "local-probe-key",
        "ANTHROPIC_MODEL": "probe-model",
        "ANTHROPIC_SMALL_FAST_MODEL": "probe-model",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_DISABLE_TELEMETRY": "1",
        "DISABLE_AUTOUPDATER": "1",
    }


def _probe_codex_toml(stub: str) -> str:
    return f"""model = "probe-model"
model_provider = "local-probe"
approval_policy = "never"
sandbox_mode = "read-only"

[model_providers.local-probe]
name = "Local probe"
base_url = "{stub}/v1"
env_key = "LOCAL_PROBE_API_KEY"
wire_api = "responses"
"""


def _codex_prepare(home: Path, stub: str) -> None:
    write_text(home / ".codex" / "config.toml", _probe_codex_toml(stub))


def _codex_env(stub: str) -> dict[str, str]:
    return {
        "LOCAL_PROBE_API_KEY": "local-probe-key",
        "OPENAI_API_KEY": "local-probe-key",
        "CODEX_DISABLE_TELEMETRY": "1",
    }


def _openinterpreter_prepare(home: Path, stub: str) -> None:
    write_text(home / ".openinterpreter" / "config.toml", _probe_codex_toml(stub))


def _openinterpreter_env(stub: str) -> dict[str, str]:
    return {
        "LOCAL_PROBE_API_KEY": "local-probe-key",
        # Set explicitly so Windows does not fall back to the real profile
        # directory when resolving its config/state home.
        "INTERPRETER_HOME": os.path.join("{home}", ".openinterpreter"),
    }


def _gemini_prepare(home: Path, stub: str) -> None:
    settings = {
        "security": {"auth": {"selectedType": "gemini-api-key"}},
        "model": {"name": "gemini-probe"},
    }
    write_json(home / ".gemini" / "settings.json", settings)
    write_text(
        home / ".gemini" / ".env",
        f"GEMINI_API_KEY=local-probe-key\nGOOGLE_GEMINI_BASE_URL={stub}\nGEMINI_MODEL=gemini-probe\n",
    )


def _gemini_env(stub: str) -> dict[str, str]:
    return {
        "GEMINI_API_KEY": "local-probe-key",
        "GOOGLE_GEMINI_BASE_URL": stub,
        "GEMINI_MODEL": "gemini-probe",
        "GEMINI_CLI_TRUST_WORKSPACE": "true",
        "GEMINI_CLI_DISABLE_TELEMETRY": "1",
    }


def _goose_prepare(home: Path, stub: str) -> None:
    config = "\n".join(
        [
            "GOOSE_PROVIDER: openai",
            "GOOSE_MODEL: local-probe",
            f"OPENAI_HOST: {stub}",
            "OPENAI_BASE_PATH: v1/chat/completions",
            "GOOSE_MAX_TURNS: 1",
            "",
        ]
    )
    write_text(home / ".config" / "goose" / "config.yaml", config)


def _goose_env(stub: str) -> dict[str, str]:
    return {
        "GOOSE_PROVIDER": "openai",
        "GOOSE_MODEL": "local-probe",
        "OPENAI_HOST": stub,
        "OPENAI_BASE_PATH": "v1/chat/completions",
        "OPENAI_API_KEY": "local-probe-key",
        "GOOSE_DISABLE_KEYRING": "1",
        "GOOSE_MAX_TURNS": "1",
        "GOOSE_TELEMETRY_ENABLED": "false",
    }


def _crush_prepare(home: Path, stub: str) -> None:
    config = {
        "$schema": "https://charm.land/crush.json",
        "providers": {
            "local-probe": {
                "name": "Local probe",
                "type": "completions",
                "base_url": stub + "/v1",
                "api_key": "local-probe-key",
                "models": [
                    {
                        "id": "local-probe",
                        "name": "local-probe",
                        "context_window": 128000,
                        "default_max_tokens": 512,
                    }
                ],
            }
        },
        "models": {
            "large": {"provider": "local-probe", "model": "local-probe"},
            "small": {"provider": "local-probe", "model": "local-probe"},
        },
        "options": {"disable_provider_auto_update": True, "metrics": False},
    }
    write_json(home / ".config" / "crush" / "crush.json", config)


def _crush_env(stub: str) -> dict[str, str]:
    return {"CRUSH_DISABLE_PROVIDER_AUTO_UPDATE": "1"}


def _pi_prepare(home: Path, stub: str) -> None:
    models = {
        "providers": {
            "local-probe": {
                "baseUrl": stub + "/v1",
                "api": "openai-completions",
                "apiKey": "local-probe-key",
                "models": [{"id": "local-probe", "name": "local-probe"}],
            }
        }
    }
    write_json(home / ".pi" / "agent" / "models.json", models)


def _pi_env(stub: str) -> dict[str, str]:
    return {"PI_CODING_AGENT_DIR": ""}


def _qwen_prepare(home: Path, stub: str) -> None:
    settings = {
        "selectedAuthType": "openai",
        "model": {"name": "local-probe"},
        "providers": {
            "openai": {
                "baseUrl": stub + "/v1",
                "apiKey": "local-probe-key",
                "models": [{"id": "local-probe", "name": "local-probe"}],
            }
        },
    }
    write_json(home / ".qwen" / "settings.json", settings)


def _qwen_env(stub: str) -> dict[str, str]:
    return {
        "OPENAI_BASE_URL": stub + "/v1",
        "OPENAI_API_KEY": "local-probe-key",
        "OPENAI_MODEL": "local-probe",
        "QWEN_MODEL": "local-probe",
    }


def _generic_openai_env(stub: str) -> dict[str, str]:
    return {
        "OPENAI_BASE_URL": stub + "/v1",
        "OPENAI_API_BASE": stub + "/v1",
        "OPENAI_API_KEY": "local-probe-key",
        "OPENAI_MODEL": "local-probe",
    }


def _iflow_prepare(home: Path, stub: str) -> None:
    settings = {
        "selectedAuthType": "openai-compatible",
        "apiKey": "local-probe-key",
        "baseUrl": stub + "/v1",
        "modelName": "local-probe",
    }
    write_json(home / ".iflow" / "settings.json", settings)


def _tau_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".tau" / "config.json",
        json.dumps(
            {
                "provider": "openai",
                "model": "local-probe",
                "api_base": stub + "/v1",
                "api_key": "local-probe-key",
            },
            indent=2,
        )
        + "\n",
    )


def _hermes_prepare(home: Path, stub: str) -> None:
    config = "\n".join(
        [
            "model:",
            "  provider: openai",
            "  model: local-probe",
            f"  base_url: {stub}/v1",
            "  api_key: local-probe-key",
            "",
        ]
    )
    write_text(home / ".hermes" / "config.yaml", config)


def _openclaw_prepare(home: Path, stub: str) -> None:
    config = {
        "models": {
            "providers": {
                "local-probe": {
                    "baseUrl": stub + "/v1",
                    "apiKey": "local-probe-key",
                    "api": "openai-completions",
                    "models": [{"id": "local-probe", "name": "local-probe"}],
                }
            }
        },
        "agents": {"defaults": {"model": {"primary": "local-probe/local-probe"}}},
    }
    write_json(home / ".openclaw" / "openclaw.json", config)


def _mimo_prepare(home: Path, stub: str) -> None:
    config = {
        "provider": {
            "local-probe": {
                "npm": "@ai-sdk/openai-compatible",
                "options": {"baseURL": stub + "/v1", "apiKey": "local-probe-key"},
                "models": {"local-probe": {"name": "local-probe"}},
            }
        },
        "model": "local-probe/local-probe",
    }
    write_json(home / ".config" / "mimocode" / "mimocode.json", config)
    write_json(home / ".config" / "opencode" / "opencode.json", config)


def _vibe_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".vibe" / "config.toml",
        f"""active_model = "local-probe"
[[providers]]
name = "openai"
api_base = "{stub}/v1"
api_key_env_var = "OPENAI_API_KEY"
""",
    )


def _vibe_env(stub: str) -> dict[str, str]:
    return {
        "MISTRAL_API_BASE": stub + "/v1",
        "MISTRAL_BASE_URL": stub + "/v1",
        "MISTRAL_API_KEY": "local-probe-key",
        **_generic_openai_env(stub),
    }


def _freehand_prepare(home: Path, stub: str) -> None:
    write_json(
        home / ".freehand" / "config.json",
        {"provider": "openai", "model": "local-probe", "base_url": stub + "/v1", "api_key": "local-probe-key"},
    )


def _reasonix_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".reasonix" / "config.toml",
        f"""config_version = 11
default_model = "local-probe/local-probe"

[[providers]]
name = "local-probe"
kind = "openai"
base_url = "{stub}/v1"
models = ["local-probe"]
default = "local-probe"
api_key_env = "LOCAL_PROBE_API_KEY"
""",
    )


def _factory_prepare(home: Path, stub: str) -> None:
    write_json(
        home / ".factory" / "config.json",
        {
            "custom_models": [
                {
                    "id": "local-probe",
                    "provider": "openai",
                    "base_url": stub + "/v1",
                    "api_key": "local-probe-key",
                }
            ],
            "default_model": "local-probe",
        },
    )


def _dsh_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".dsh" / "profiles" / "headless" / "cordis.patch.yml",
        f"""- id: llm-pi-ai
  config:
    providers:
      local-probe:
        apiKeyEnv: LOCAL_PROBE_API_KEY
        api: openai-completions
        baseURL: {stub}/v1
        models:
          - id: local-probe
- id: agent-default-model
  config:
    provider: local-probe
    model: local-probe
""",
    )


def _dsh_env(stub: str) -> dict[str, str]:
    return {
        "LOCAL_PROBE_API_KEY": "local-probe-key",
        "DSH_HOME": os.path.join("{home}", ".dsh"),
    }


def _letta_prepare(home: Path, stub: str) -> None:
    write_json(
        home / ".letta" / "settings.json",
        {
            "lastAgent": None,
            "tokenStreaming": False,
            "preferredBackendMode": "local",
        },
    )
    write_json(
        home / ".letta" / "lc-local-backend" / "providers" / "auth.json",
        {
            "version": 1,
            "providers": {
                "openai-compatible": {
                    "id": "local-provider-openai-compatible",
                    "name": "openai-compatible",
                    "provider_type": "openai-compatible",
                    "provider_category": "byok",
                    "auth": {"type": "api", "key": "local-probe-key"},
                    "base_url": stub + "/v1",
                    "created_at": "2027-01-02T00:00:00.000Z",
                    "updated_at": "2027-01-02T00:00:00.000Z",
                }
            },
        },
    )


def _letta_env(stub: str) -> dict[str, str]:
    return {
        "LETTA_CONFIG_DIR": os.path.join("{home}", ".letta"),
        "LETTA_LOCAL_BACKEND_DIR": os.path.join("{home}", ".letta", "lc-local-backend"),
    }


def _kimi_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".kimi-code" / "config.toml",
        f"""default_model = "local-probe"

[providers.local-probe]
type = "openai"
base_url = "{stub}/v1"
api_key = "local-probe-key"

[models.local-probe]
provider = "local-probe"
model = "local-probe"
max_context_size = 128000
capabilities = ["tool_use"]
""",
    )


def _minimax_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".minimax" / "config.yaml",
        f"""offline: true
defaultModel: custom_provider:local-probe/local-probe
dataContribution:
  enabled: false
custom_provider:
  local-probe:
    name: Local probe
    kind: custom
    enabled: true
    api: openai-completions
    options:
      apiKey: local-probe-key
      baseURL: {stub}/v1
      authMode: api-key
    models:
      local-probe:
        reasoning: false
""",
    )


def _grok_prepare(home: Path, stub: str) -> None:
    write_text(
        home / ".grok" / "config.toml",
        f"""[models]
default = "local-probe"

[model.local-probe]
model = "local-probe"
base_url = "{stub}/v1"
api_key = "local-probe-key"
api_backend = "chat_completions"
context_window = 128000
""",
    )


def _opencode_args() -> list[str]:
    return ["run", "--standalone", "--model", "openai/local-probe", "--format", "json", PROMPT]


def _simple_env(extra: dict[str, str] | None = None) -> Callable[[str], dict[str, str]]:
    def builder(stub: str) -> dict[str, str]:
        env = _generic_openai_env(stub)
        if extra:
            env.update({k: v.replace("{stub}", stub) for k, v in extra.items()})
        return env

    return builder


PROFILES: list[Profile] = [
    Profile("opencode", "opencode", _opencode_args(), prepare=_opencode_prepare, env=_opencode_env),
    Profile(
        "claude-code",
        "claude",
        ["--print", "--output-format", "json", "--model", "probe-model", PROMPT],
        prepare=_claude_prepare,
        env=_claude_env,
    ),
    Profile(
        "codex",
        "codex",
        ["exec", "--skip-git-repo-check", "--model", "probe-model", PROMPT],
        prepare=_codex_prepare,
        env=_codex_env,
    ),
    Profile(
        "gemini-cli",
        "gemini",
        ["-p", PROMPT, "--model", "gemini-probe"],
        prepare=_gemini_prepare,
        env=_gemini_env,
    ),
    Profile(
        "goose",
        "goose",
        ["run", "--provider", "openai", "--model", "local-probe", "--text", PROMPT],
        prepare=_goose_prepare,
        env=_goose_env,
    ),
    Profile("crush", "crush", ["run", "-m", "local-probe/local-probe", PROMPT], prepare=_crush_prepare, env=_crush_env),
    Profile(
        "pi",
        "pi",
        ["-p", PROMPT, "--model", "local-probe/local-probe"],
        prepare=_pi_prepare,
        env=_simple_env(),
    ),
    Profile(
        "qwen-code",
        "qwen",
        ["-p", PROMPT],
        prepare=_qwen_prepare,
        env=_qwen_env,
    ),
    Profile(
        "iflow-cli",
        "iflow",
        ["-p", PROMPT],
        prepare=_iflow_prepare,
        env=_simple_env({"IFLOW_BASE_URL": "{stub}/v1"}),
    ),
    Profile("hermes", "hermes", ["chat", "-q", PROMPT], prepare=_hermes_prepare, env=_simple_env({"HERMES_MODEL": "local-probe"})),
    Profile("tau", "tau", ["-p", PROMPT], prepare=_tau_prepare, env=_simple_env({"TAU_MODEL": "local-probe"})),
    Profile("openhands", "openhands", ["--task", PROMPT], env=_simple_env({"OPENHANDS_MODEL": "openai/local-probe"})),
    Profile("factory-droid", "droid", ["exec", PROMPT], prepare=_factory_prepare, env=_simple_env()),
    Profile(
        "reasonix",
        "reasonix",
        ["run", PROMPT],
        prepare=_reasonix_prepare,
        env=_simple_env({"REASONIX_HOME": os.path.join("{home}", ".reasonix"), "LOCAL_PROBE_API_KEY": "local-probe-key"}),
    ),
    Profile("freehand", "freehand", ["-p", PROMPT], prepare=_freehand_prepare, env=_simple_env()),
    Profile("deepseek-harness", "dsh", ["--profile", "headless", PROMPT], prepare=_dsh_prepare, env=_dsh_env),
    Profile("openclaw", "openclaw", ["agent", "--message", PROMPT, "--local"], prepare=_openclaw_prepare, env=_simple_env()),
    Profile("mimo-code", ("mimo", "mcode"), ["run", PROMPT, "--model", "local-probe/local-probe"], prepare=_mimo_prepare, env=_simple_env()),
    Profile(
        "letta-code",
        "letta",
        ["--backend", "local", "-p", PROMPT, "-m", "openai-compatible/probe-model"],
        prepare=_letta_prepare,
        env=_letta_env,
    ),
    Profile(
        "kimi-code",
        "kimi",
        ["-p", PROMPT],
        prepare=_kimi_prepare,
        env=_simple_env({"KIMI_CODE_HOME": os.path.join("{home}", ".kimi-code")}),
    ),
    Profile(
        "minimax-code",
        ("minimax", "mcode"),
        ["exec", "--model", "custom_provider:local-probe/local-probe", PROMPT],
        prepare=_minimax_prepare,
        env=_simple_env({"MINIMAX_DATA_DIR": os.path.join("{home}", ".minimax"), "MCODE_OFFLINE": "1"}),
    ),
    Profile(
        "grok-build",
        "grok",
        ["-p", PROMPT, "-m", "local-probe"],
        prepare=_grok_prepare,
        env=_simple_env({"GROK_HOME": os.path.join("{home}", ".grok")}),
    ),
    Profile("vibe", "vibe", ["-p", PROMPT], prepare=_vibe_prepare, env=_vibe_env),
    Profile(
        "open-interpreter",
        "interpreter",
        ["exec", "--skip-git-repo-check", "--model", "probe-model", PROMPT],
        prepare=_openinterpreter_prepare,
        env=_openinterpreter_env,
    ),
    Profile("muse-code", "muse", ["exec", PROMPT], env=_simple_env()),
    Profile("antigravity", "agy", ["-p", PROMPT], env=_simple_env()),
    Profile("auggie", "auggie", ["-p", PROMPT], env=_simple_env({"AUGMENT_API_URL": "{stub}/v1"})),
    Profile("paseo", "paseo", ["daemon", "run"], env=_simple_env()),
    Profile("devin-cli", "devin", ["list"], env=_simple_env()),
    Profile("junie", "junie", ["-p", PROMPT], env=_simple_env()),
    Profile("aider", "aider", ["--model", "openai/local-probe", "--yes", "--message", PROMPT], env=_simple_env()),
    Profile("cursor-cli", "cursor-agent", ["-p", PROMPT], env=_simple_env()),
    Profile("jcode", "jcode", ["-p", PROMPT], env=_simple_env()),
    Profile("trae", ("traecli", "traex"), ["-p", PROMPT], env=_simple_env()),
    Profile("zcode", "zcode", ["-p", PROMPT], env=_simple_env()),
]


def os_key() -> str:
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("win"):
        return "windows"
    return "linux"


def base_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in REMOVED_ENV:
        env.pop(key, None)
    home_str = str(home)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["APPDATA"] = str(home / "AppData" / "Roaming")
    env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["XDG_STATE_HOME"] = str(home / ".local" / "state")
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    env["CI"] = "1"
    env["TERM"] = "dumb"
    env["NO_COLOR"] = "1"
    env["DO_NOT_TRACK"] = "1"
    env["DISABLE_TELEMETRY"] = "1"
    env["DISABLE_AUTOUPDATER"] = "1"
    return env


def profile_env(profile: Profile, home: Path, stub: str) -> dict[str, str]:
    if profile.env is None:
        return {}
    return {
        key: value.replace("{stub}", stub).replace("{home}", str(home))
        for key, value in profile.env(stub).items()
        if value != ""
    }


def resolve_binary(profile: Profile) -> str | None:
    names = profile.binary if isinstance(profile.binary, tuple) else (profile.binary,)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def _terminate_process_tree(proc: subprocess.Popen) -> None:
    if sys.platform.startswith("win"):
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _close_streams(proc: subprocess.Popen) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def run_executable(exe: str, args: list[str], *, cwd: str, env: dict[str, str], timeout: int, stdin=None, capture_output: bool = True):
    if sys.platform.startswith("win") and exe.lower().endswith((".cmd", ".bat")):
        argv = subprocess.list2cmdline([exe, *args])
        shell = True
    else:
        argv = [exe, *args]
        shell = False
    kwargs: dict = {}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=stdin,
        stdout=subprocess.PIPE if capture_output else None,
        stderr=subprocess.PIPE if capture_output else None,
        shell=shell,
        **kwargs,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Windows shell wrappers (.cmd) can leave child processes holding the
        # stdout/stderr pipes open; kill the whole tree and never block on the
        # post-timeout communicate() cleanup.
        _terminate_process_tree(proc)
        try:
            proc.communicate(timeout=5)
        except Exception:
            _close_streams(proc)
        raise
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)


def sanitize_version(raw: str) -> str:
    match = VERSION_RE.search(raw)
    if not match:
        return "unrecorded"
    value = match.group(0)
    if len(value) > 64:
        value = value[:64]
    return value


def probe_version(profile: Profile, exe: str, env: dict[str, str]) -> str:
    try:
        proc = run_executable(
            exe,
            profile.version_args,
            cwd=str(Path(env["HOME"])),
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=12,
        )
    except Exception:
        return "unrecorded"
    raw = (proc.stdout or b"")[:MAX_CAPTURE].decode("utf-8", "replace")
    if not VERSION_RE.search(raw):
        raw = (proc.stderr or b"")[:MAX_CAPTURE].decode("utf-8", "replace")
    return sanitize_version(raw)


def classify_blocker(exit_code: int | None, timed_out: bool, stdout: str, stderr: str) -> str:
    if timed_out:
        return "command-timed-out"
    if exit_code not in (0, None):
        lowered = (stdout + "\n" + stderr).lower()
        if any(token in lowered for token in ("401", "403", "unauthorized", "authentication", "api key", "api_key", "login")):
            return "auth-or-endpoint-rejected"
        if any(token in lowered for token in ("404", "not found", "unknown endpoint")):
            return "endpoint-not-found"
        if any(token in lowered for token in ("connection refused", "timed out", "timeout", "network", "econnrefused")):
            return "network-or-timeout"
        if any(token in lowered for token in ("config", "invalid json", "parse", "missing required")):
            return "config-rejected"
        return f"exit-code-{exit_code}"
    return ""


def run_sensor_json(sensor: Path, args: list[str], env: dict[str, str], timeout: int = 90) -> dict | list:
    proc = subprocess.run(
        [str(sensor), *args],
        cwd=str(env["HOME"]),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"sensor {' '.join(args)} failed with exit {proc.returncode}")
    return json.loads((proc.stdout or b"{}").decode("utf-8", "replace"))


def summarize_sensor(sensor: Path, home: Path, env: dict[str, str], adapter_slugs: set[str], expected_bundles: set[str]) -> dict:
    paths = run_sensor_json(sensor, ["paths", "--json"], env, timeout=45)
    discovered = sorted({row.get("slug", "") for row in paths if isinstance(row, dict) and row.get("slug")})
    found = bool(expected_bundles.intersection(discovered))
    batch = run_sensor_json(sensor, ["scan", "--json"], env, timeout=90)
    sessions = batch.get("sessions") or []
    parsed_sessions = 0
    parsed_turns = 0
    parsed_actions = 0
    for session in sessions:
        slug = (session.get("attribution") or {}).get("toolSlug", "")
        if adapter_slugs and slug not in adapter_slugs:
            continue
        parsed_sessions += 1
        parsed_turns += len(session.get("turns") or [])
        parsed_actions += len(session.get("actions") or [])
    timeline = run_sensor_json(sensor, ["timeline", "--path", str(home), "--format", "json"], env, timeout=90)
    timeline_sessions = timeline.get("sessions") if isinstance(timeline, dict) else []
    timeline_sessions = timeline_sessions if isinstance(timeline_sessions, list) else []
    timeline_events = 0
    for item in timeline_sessions:
        if isinstance(item, dict):
            events = item.get("events")
            timeline_events += len(events) if isinstance(events, list) else 0
    return {
        "discoveredBundles": discovered,
        "expectedPathFound": found,
        "parsedSessions": parsed_sessions,
        "parsedTurns": parsed_turns,
        "parsedActions": parsed_actions,
        "timelineSessions": len(timeline_sessions),
        "timelineEvents": timeline_events,
    }


def _selftest() -> int:
    profile = next(p for p in PROFILES if p.surface == "open-interpreter")
    assert profile.prepare is _openinterpreter_prepare, profile
    assert "--skip-git-repo-check" in profile.args, profile.args
    assert profile.env is _openinterpreter_env, profile

    with tempfile.TemporaryDirectory(prefix="deep-probe-selftest-") as tmp:
        home = Path(tmp)
        stub = "http://127.0.0.1:9"
        profile.prepare(home, stub)
        config = (home / ".openinterpreter" / "config.toml").read_text(encoding="utf-8")
        assert 'model = "probe-model"' in config
        assert 'model_provider = "local-probe"' in config
        assert f'base_url = "{stub}/v1"' in config
        assert 'env_key = "LOCAL_PROBE_API_KEY"' in config
        assert 'wire_api = "responses"' in config
        env = profile_env(profile, home, stub)
        assert env.get("LOCAL_PROBE_API_KEY") == "local-probe-key", env
        assert env.get("INTERPRETER_HOME") == str(home / ".openinterpreter"), env

        prepared = {
            "iflow-cli": (".iflow/settings.json", '"selectedAuthType": "openai-compatible"'),
            "reasonix": (".reasonix/config.toml", 'default_model = "local-probe/local-probe"'),
            "mimo-code": (".config/mimocode/mimocode.json", '"model": "local-probe/local-probe"'),
            "kimi-code": (".kimi-code/config.toml", 'default_model = "local-probe"'),
            "minimax-code": (".minimax/config.yaml", "custom_provider:local-probe/local-probe"),
            "grok-build": (".grok/config.toml", "[model.local-probe]"),
            "deepseek-harness": (".dsh/profiles/headless/cordis.patch.yml", "llm-pi-ai"),
            "letta-code": (".letta/lc-local-backend/providers/auth.json", "openai-compatible"),
        }
        profiles = {p.surface: p for p in PROFILES}
        for surface, (rel, marker) in prepared.items():
            probe = profiles[surface]
            surface_home = home / surface
            probe.prepare(surface_home, stub)
            text = (surface_home / rel).read_text(encoding="utf-8")
            assert marker in text, (surface, marker, text[:200])
            expanded = profile_env(probe, surface_home, stub)
            assert all("{home}" not in v and "{stub}" not in v for v in expanded.values()), expanded

        overrides = (
            "INTERPRETER_HOME",
            "CODEX_HOME",
            "CLAUDE_CONFIG_DIR",
            "XDG_DATA_HOME",
        )
        saved = {key: os.environ.get(key) for key in overrides}
        try:
            for key in overrides:
                os.environ[key] = str(home / "outside")
            probe_env = base_env(home)
            assert probe_env["HOME"] == str(home)
            assert probe_env["USERPROFILE"] == str(home)
            assert probe_env["XDG_DATA_HOME"] == str(home / ".local" / "share")
            for key in ("INTERPRETER_HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR"):
                assert key not in probe_env, (key, probe_env.get(key))
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        start = time.monotonic()
        try:
            run_executable(
                sys.executable,
                ["-c", "import time; time.sleep(30)"],
                cwd=str(home),
                env=os.environ.copy(),
                stdin=subprocess.DEVNULL,
                timeout=0.4,
            )
            raise AssertionError("expected timeout")
        except subprocess.TimeoutExpired:
            pass
        assert time.monotonic() - start < 5, "timeout cleanup hung"
        if sys.platform.startswith("win"):
            script = home / "sleep.cmd"
            script.write_text(
                f'@"{sys.executable}" -c "import time; time.sleep(30)"\r\n',
                encoding="ascii",
            )
            start = time.monotonic()
            try:
                run_executable(
                    str(script),
                    [],
                    cwd=str(home),
                    env=os.environ.copy(),
                    stdin=subprocess.DEVNULL,
                    timeout=0.4,
                )
                raise AssertionError("expected .cmd timeout")
            except subprocess.TimeoutExpired:
                pass
            assert time.monotonic() - start < 10, ".cmd timeout cleanup hung"
    print("ok: deep-session probe self-test passed")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return _selftest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sensor", required=True, help="path to aperture-sensor binary")
    parser.add_argument("--work-root", required=True, help="fresh directory for isolated profile homes")
    parser.add_argument("--report", required=True, help="output JSON report path")
    parser.add_argument("--tree-out", default="", help="optional relative file/directory tree JSON path")
    parser.add_argument("--profile-timeout", type=int, default=45)
    parser.add_argument("--only", default="", help="comma-separated surface slugs (local debugging)")
    args = parser.parse_args(argv)

    sensor = Path(args.sensor).resolve()
    work_root = Path(args.work_root).resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    only = {item.strip() for item in args.only.split(",") if item.strip()}

    capability_info: dict[str, dict] = {}
    capabilities_error = ""
    try:
        caps = run_sensor_json(sensor, ["capabilities", "--json"], base_env(work_root), timeout=45)
        if isinstance(caps, list):
            for cap in caps:
                if isinstance(cap, dict) and isinstance(cap.get("agent"), str):
                    capability_info[cap["agent"]] = cap
    except Exception as exc:  # non-fatal; report every profile ineligible
        capabilities_error = f"capabilities-unavailable: {type(exc).__name__}"

    stub = StubServer().start()
    profiles_report: list[dict] = []
    warnings: list[str] = []
    try:
        for profile in PROFILES:
            if only and profile.surface not in only:
                continue
            home = work_root / profile.surface
            for sub in (
                home / ".config",
                home / ".local" / "share",
                home / ".cache",
                home / ".local" / "state",
                home / "AppData" / "Roaming",
                home / "AppData" / "Local",
                home / "workspace",
            ):
                sub.mkdir(parents=True, exist_ok=True)
            env = base_env(home)
            env.update(profile_env(profile, home, stub.base_url))
            cap = capability_info.get(profile.surface, {})
            adapter_slugs = set(cap.get("adapters") or [profile.surface])
            expected_bundles = set(cap.get("pathBundles") or [])

            exe = resolve_binary(profile)
            row: dict = {
                "surface": profile.surface,
                "attempted": False,
                "binaryFound": bool(exe),
                "appVersion": "unrecorded",
                "exitCode": None,
                "timedOut": False,
                "stubRequests": 0,
                "discoveredBundles": [],
                "expectedBundles": sorted(expected_bundles),
                "expectedPathFound": False,
                "parsedSessions": 0,
                "parsedTurns": 0,
                "parsedActions": 0,
                "timelineSessions": 0,
                "timelineEvents": 0,
                "eligibleForVerified": False,
                "blocker": "",
            }
            if not exe:
                row["blocker"] = "not-installed"
                profiles_report.append(row)
                continue
            row["appVersion"] = probe_version(profile, exe, env)
            row["attempted"] = True
            if profile.prepare is not None:
                try:
                    profile.prepare(home, stub.base_url)
                except Exception as exc:
                    row["blocker"] = f"config-seed-failed: {type(exc).__name__}"
                    profiles_report.append(row)
                    continue
            before = stub.report()["totalRequests"]
            timed_out = False
            exit_code: int | None = None
            stdout = stderr = ""
            try:
                proc = run_executable(
                    exe,
                    [a.replace("{prompt}", PROMPT) for a in profile.args],
                    cwd=str(home / "workspace"),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    timeout=profile.timeout,
                )
                exit_code = proc.returncode
                stdout = (proc.stdout or b"")[:MAX_CAPTURE].decode("utf-8", "replace")
                stderr = (proc.stderr or b"")[:MAX_CAPTURE].decode("utf-8", "replace")
            except subprocess.TimeoutExpired:
                timed_out = True
            except Exception as exc:
                row["blocker"] = f"launch-failed: {type(exc).__name__}"
                profiles_report.append(row)
                continue
            time.sleep(0.2)
            row["exitCode"] = exit_code
            row["timedOut"] = timed_out
            row["stubRequests"] = stub.report()["totalRequests"] - before

            try:
                summary = summarize_sensor(sensor, home, env, adapter_slugs, expected_bundles)
                row.update(summary)
            except Exception as exc:
                row["blocker"] = f"sensor-parse-failed: {type(exc).__name__}"
            if not row["blocker"]:
                if timed_out:
                    row["blocker"] = "command-timed-out"
                elif exit_code != 0:
                    row["blocker"] = classify_blocker(exit_code, False, stdout, stderr)
                elif row["stubRequests"] == 0:
                    row["blocker"] = "no-model-stub-request"
                elif row["parsedSessions"] < 1 or (row["parsedTurns"] + row["parsedActions"]) < 1:
                    row["blocker"] = "no-parsed-session-or-event-row"
                elif not expected_bundles:
                    row["blocker"] = "missing-capability-path-bundle-metadata"
                elif not row["expectedPathFound"]:
                    row["blocker"] = "expected-path-not-discovered"
                elif capabilities_error:
                    row["blocker"] = capabilities_error
            row["eligibleForVerified"] = row["blocker"] == ""
            if not row["eligibleForVerified"]:
                warnings.append(f"deep-session probe gap: {profile.surface}: {row['blocker']}")
            profiles_report.append(row)
    finally:
        stub_report = stub.report()
        stub.stop()

    report = {
        "schemaVersion": 1,
        "os": os_key(),
        "platform": sys.platform,
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "stub": stub_report,
        "profiles": profiles_report,
        "eligibleSurfaces": [row["surface"] for row in profiles_report if row["eligibleForVerified"]],
        "warnings": warnings,
    }
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.tree_out:
        files: list[str] = []
        dirs: list[str] = []
        for root, subdirs, names in os.walk(work_root):
            subdirs[:] = sorted(d for d in subdirs if d != "node_modules")
            rel_root = Path(root).relative_to(work_root)
            for name in subdirs:
                dirs.append(str((rel_root / name).as_posix()))
            for name in sorted(names):
                rel = rel_root / name
                files.append(rel.as_posix())
        tree = {
            "schemaVersion": 1,
            "os": report["os"],
            "dirs": sorted(set(dirs))[:4000],
            "files": sorted(set(files))[:4000],
            "truncated": len(files) > 4000 or len(dirs) > 4000,
        }
        tree_path = Path(args.tree_out)
        tree_path.parent.mkdir(parents=True, exist_ok=True)
        tree_path.write_text(json.dumps(tree, indent=2) + "\n", encoding="utf-8")
    print(
        f"deep-session probe: {len(report['eligibleSurfaces'])}/{len(profiles_report)} profiles eligible for real-host-session evidence "
        f"({len(warnings)} warning(s)); report={report_path}"
    )
    for warning in warnings:
        print("::warning::" + warning)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
