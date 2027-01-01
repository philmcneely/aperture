#!/usr/bin/env python3
"""End-to-end live retest on a disposable Docker Compose stack.

Exercises one real hook decision, prompt-secret prevention, sealed ingest,
offline timeline, signed portable case verification, and signed rule-bundle
rollout against Postgres + the server container. Secrets are generated into a
private temporary directory, never printed, and removed on exit.
"""
import base64
import json
import os
import secrets as pysecrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SENSOR = Path(os.environ.get("APERTURE_SENSOR_BIN", ROOT / "sensor" / "bin" / "aperture-sensor")).resolve()


def log(message):
    print(f"e2e: {message}", flush=True)


def fail(message):
    raise RuntimeError(message)


def run(cmd, *, env=None, input_text=None, check=True, cwd=None, return_proc=False):
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(cwd or ROOT),
    )
    if check and proc.returncode != 0:
        detail = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
        raise RuntimeError(f"command failed ({Path(cmd[0]).name} {cmd[1:3]}): {detail[-3000:]}")
    if return_proc:
        return proc
    return proc.stdout.strip()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_secret(path, value, *, newline=False):
    text = value + ("\n" if newline and value else "")
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def clean_env():
    return {key: value for key, value in os.environ.items() if not key.startswith("APERTURE_")}


def main():
    if not SENSOR.is_file():
        fail(f"sensor binary not found at {SENSOR} (build it or set APERTURE_SENSOR_BIN)")
    if not shutil.which("docker"):
        fail("docker is required")
    if os.name == "nt":
        fail("e2e-live.py currently targets POSIX hosts")

    tmp = Path(tempfile.mkdtemp(prefix="aperture-e2e-"))
    os.chmod(tmp, 0o700)
    secrets_dir = tmp / "secrets"
    secrets_dir.mkdir(mode=0o700)
    empty_env = tmp / "empty.env"
    empty_env.write_text("", encoding="utf-8")

    project = f"aperture-e2e-{os.getpid()}-{pysecrets.token_hex(3)}"
    server_port = free_port()
    postgres_port = free_port()
    collector_port = free_port()
    enforce_port = free_port()
    base_url = f"http://127.0.0.1:{server_port}"

    compose_env = os.environ.copy()
    compose_env.update({
        "APERTURE_SECRETS_DIR": str(secrets_dir),
        "APERTURE_PORT": str(server_port),
        "POSTGRES_PORT": str(postgres_port),
        "APERTURE_BIND_HOST": "0.0.0.0",
        "APERTURE_ALLOW_PLAINTEXT": "1",
        "APERTURE_DEMO": "0",
        "APERTURE_UID": str(os.getuid()),
        "APERTURE_GID": str(os.getgid()),
        "APERTURE_COLLECTOR_PORT": str(collector_port),
        "APERTURE_AUDIT_ANCHOR_SINKS": "collector",
        "APERTURE_AUDIT_COLLECTOR_URL": "http://collector:8789",
        "APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT": "1",
        "APERTURE_AUDIT_COLLECTOR_SYNC_SECONDS": "2",
        "APERTURE_AUDIT_CHECKPOINT_INTERVAL_SECONDS": "2",
        "APERTURE_COLLECTOR_ALLOW_PLAINTEXT": "1",
        "COMPOSE_ANSI": "never",
    })

    def compose(*args, check=True, return_proc=False):
        return run(
            [
                "docker", "compose", "-p", project, "--env-file", str(empty_env),
                "-f", str(ROOT / "docker-compose.yml"), *args,
            ],
            env=compose_env,
            check=check,
            return_proc=return_proc,
        )

    enforce_proc = None
    enforce_log_handle = None
    up_attempted = False
    try:
        # ── secrets and credentials (never logged) ──────────────────────
        pg_password = pysecrets.token_hex(24)
        sensor_token = "e2e-sensor-" + pysecrets.token_hex(20)
        write_secret(secrets_dir / "postgres_password", pg_password, newline=True)
        write_secret(
            secrets_dir / "db_url",
            f"postgres://aperture:{pg_password}@postgres:5432/aperture",
            newline=True,
        )
        write_secret(secrets_dir / "api_tokens", sensor_token, newline=True)
        write_secret(secrets_dir / "host_policy", json.dumps({"paste.rs": "block"}), newline=True)
        for name in (
            "capture_public_key", "capture_private_seed", "slack_webhook_url",
            "oidc_client_secret", "anthropic_admin_key", "openai_admin_key", "aws_credentials",
        ):
            write_secret(secrets_dir / name, "")

        policy_seed_file = tmp / "policy-seed"
        policy_pub_file = tmp / "policy.pub"
        run([
            str(SENSOR), "case", "keygen",
            "--seed-file", str(policy_seed_file),
            "--public-key-file", str(policy_pub_file),
        ])
        policy_seed = policy_seed_file.read_text(encoding="utf-8").strip()
        policy_pub_b64 = base64.b64encode(policy_pub_file.read_bytes()).decode("ascii")
        write_secret(secrets_dir / "policy_signing_seed", policy_seed, newline=True)
        write_secret(secrets_dir / "audit_signing_seed", policy_seed, newline=True)
        collector_write_token = "e2e-collector-write-" + pysecrets.token_hex(20)
        collector_read_token = "e2e-collector-read-" + pysecrets.token_hex(20)
        write_secret(secrets_dir / "collector_server_public_key", policy_pub_b64, newline=True)
        write_secret(secrets_dir / "collector_write_token", collector_write_token, newline=True)
        write_secret(secrets_dir / "collector_read_token", collector_read_token, newline=True)
        collector_sensor_write_token = "e2e-collector-sensor-write-" + pysecrets.token_hex(20)
        sensor_write_token_file = tmp / "sensor-collector-write.token"
        write_secret(sensor_write_token_file, collector_sensor_write_token, newline=True)
        # Legacy single-token secret stays empty; collector uses per-sensor map.
        write_secret(secrets_dir / "collector_sensor_write_token", "")
        sensor_chain_seed_file = tmp / "sensor-chain.seed"
        sensor_chain_pub_file = tmp / "sensor-chain.pub"
        run([
            str(SENSOR), "chain", "keygen",
            "--seed-file", str(sensor_chain_seed_file),
            "--public-key-file", str(sensor_chain_pub_file),
        ])
        sensor_chain_pub_bytes = sensor_chain_pub_file.read_bytes()
        sensor_chain_pub_b64 = base64.b64encode(sensor_chain_pub_bytes).decode("ascii")
        write_secret(secrets_dir / "collector_sensor_public_keys", sensor_chain_pub_b64, newline=True)
        import hashlib
        sensor_fingerprint = hashlib.sha256(sensor_chain_pub_bytes).hexdigest()[:16]
        write_secret(
            secrets_dir / "collector_sensor_write_tokens",
            f"{sensor_fingerprint}={collector_sensor_write_token}",
            newline=True,
        )

        ingest_out = run([str(SENSOR), "capture", "keygen"])
        ingest_values = {}
        for line in ingest_out.splitlines():
            if "=" in line and line.startswith("APERTURE_"):
                key, value = line.split("=", 1)
                ingest_values[key] = value
        ingest_private = ingest_values.get("APERTURE_CAPTURE_PRIVATE_SEED")
        ingest_public = ingest_values.get("APERTURE_CAPTURE_PUBLIC_KEY")
        if not ingest_private or not ingest_public:
            fail("ingest keygen output missing expected values")
        write_secret(secrets_dir / "ingest_private_seed", ingest_private, newline=True)

        # ── start disposable Compose stack ──────────────────────────────
        if os.environ.get("APERTURE_E2E_SKIP_BUILD") != "1":
            log("building server + collector images")
            compose("--profile", "audit-collector", "build", "server", "collector")
        # Generate the collector receipt keypair into the mounted secrets dir.
        run([
            "docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{secrets_dir}:/out",
            "--entrypoint", "node", "aperture-collector:local",
            "dist/collector/main.js", "keygen",
            "--seed-file", "/out/collector_signing_seed",
            "--public-key-file", "/out/collector_public_key",
        ])
        log("starting Postgres + server + collector")
        up_attempted = True
        compose("--profile", "audit-collector", "up", "-d", "--wait", "--wait-timeout", "120", "server", "collector")
        wait_http(f"{base_url}/readyz", timeout=90)
        wait_http(f"http://127.0.0.1:{collector_port}/healthz", timeout=30)

        admin_out = compose("exec", "-T", "server", "node", "dist/cli/main.js", "demo", "token")
        admin_token = ""
        for line in admin_out.splitlines():
            if line.startswith("APERTURE_DEMO_TOKEN="):
                admin_token = line.split("=", 1)[1].strip()
        if not admin_token.startswith("apt_"):
            fail("failed to mint human admin token")

        # ── offline timeline from a copied artifact layout ──────────────
        fake_home = tmp / "home"
        project_dir = fake_home / ".claude" / "projects" / "e2e"
        project_dir.mkdir(parents=True, mode=0o700)
        fixture = "\n".join([
            json.dumps({
                "type": "user", "sessionId": "e2e-session-1",
                "timestamp": "2026-12-20T10:00:00Z",
                "message": {"role": "user", "content": "run the e2e command"},
            }),
            json.dumps({
                "type": "assistant", "sessionId": "e2e-session-1", "uuid": "u1", "requestId": "r1",
                "timestamp": "2026-12-20T10:00:05Z",
                "message": {
                    "id": "m1", "model": "claude",
                    "usage": {"input_tokens": 1, "output_tokens": 1},
                    "content": [{
                        "type": "tool_use", "id": "toolu_e2e", "name": "Bash",
                        "input": {"command": "echo e2e-ok"},
                    }],
                },
            }),
        ]) + "\n"
        (project_dir / "e2e-session-1.jsonl").write_text(fixture, encoding="utf-8")

        def sensor_env(**extra):
            env = clean_env()
            env["HOME"] = str(fake_home)
            env["USERPROFILE"] = str(fake_home)
            env.update(extra)
            return env

        timeline = json.loads(run([
            str(SENSOR), "timeline", "--path", str(fake_home),
            "--agent", "claude-code", "--format", "json",
        ], env=sensor_env()))
        sessions = timeline.get("sessions") or []
        if not sessions or not sessions[0].get("events"):
            fail("offline timeline found no events")
        session_id = sessions[0]["sessionId"]
        log("offline timeline ok")

        # ── sealed ingest + server persistence ──────────────────────────
        run([
            str(SENSOR), "push",
        ], env=sensor_env(
            APERTURE_SERVER_URL=base_url,
            APERTURE_TOKEN=sensor_token,
            APERTURE_INGEST_PUBLIC_KEY=ingest_public,
            APERTURE_USER_EMAIL="e2e@example.com",
        ))
        _, stats = http_json(base_url, "GET", "/api/v1/stats", admin_token, expect=200)
        if stats.get("sessions", 0) < 1 or stats.get("actions", 0) < 1:
            fail(f"sealed ingest did not persist telemetry: {stats}")
        log("sealed ingest ok")

        # ── signed rule bundle upload + rollout + sensor sync ───────────
        rule = {
            "schemaVersion": 1,
            "id": "e2e.demo_rule",
            "version": "1.0",
            "title": "E2E demo rule",
            "description": "Disposable rollout smoke rule.",
            "severity": "low",
            "tags": ["e2e"],
            "enabled": True,
            "enforce": False,
            "match": {"field": "toolClass", "op": "eq", "value": "write"},
        }
        _, upload = http_json(
            base_url, "POST", "/api/v1/rules/catalog/bundles", admin_token,
            body={"rules": [rule], "note": "e2e rollout"}, expect=201,
        )
        bundle = upload.get("bundle") or {}
        bundle_id = bundle.get("id")
        generation = bundle.get("generation")
        if not bundle_id or not generation:
            fail(f"rule upload response malformed: {upload}")
        _, rolled = http_json(
            base_url, "POST",
            f"/api/v1/rules/catalog/bundles/{urllib.parse.quote(str(bundle_id))}/rollout",
            admin_token, body={}, expect=200,
        )
        if (rolled.get("bundle") or {}).get("status") != "active":
            fail(f"rule rollout did not activate bundle: {rolled}")
        sync = json.loads(run([str(SENSOR), "rules", "sync", "--json"], env=sensor_env(
            APERTURE_SERVER_URL=base_url,
            APERTURE_TOKEN=sensor_token,
            APERTURE_POLICY_SIGNING_PUBLIC=policy_pub_b64,
        )))
        if not sync.get("synced") or sync.get("generation") != generation:
            fail(f"sensor rules sync failed: {sync}")
        log("signed rule bundle rollout + sync ok")

        # ── signed case export + offline Go verifier ────────────────────
        case_id = "e2e-case"
        http_json(
            base_url, "POST", "/api/v1/cases", admin_token,
            body={
                "caseId": case_id, "title": "E2E case",
                "description": "Disposable live retest case", "sessionIds": [session_id],
            },
            expect=201,
        )
        _, exported = http_json(
            base_url, "GET", f"/api/v1/cases/{case_id}/export?format=json", admin_token, expect=200,
        )
        files = exported.get("files") or {}
        if not files:
            fail("case export missing files map")
        case_dir = tmp / "case-bundle"
        case_dir.mkdir(mode=0o700)
        for name, content in files.items():
            if "/" in name or "\\" in name or name.startswith(".") or not isinstance(content, str):
                fail(f"case bundle returned unsafe file name: {name!r}")
            (case_dir / name).write_bytes(base64.b64decode(content))
        verified = json.loads(run([
            str(SENSOR), "case", "verify", str(case_dir),
            "--public-key", str(policy_pub_file), "--require-signature", "--json",
        ], env=sensor_env()))
        if not (verified.get("integrityValid") and verified.get("signed") and verified.get("trusted")):
            fail(f"case verify failed trust/integrity checks: {verified}")
        if verified.get("evidenceMode") != "none":
            fail(f"case verify unexpected evidence mode: {verified}")
        log("signed case export + verify ok")

        # ── live hook decision through the local enforcement endpoint ──
        enforce_token_file = fake_home / ".aperture" / "enforce.token"
        enforce_log_handle = open(tmp / "enforce.log", "w", encoding="utf-8")
        enforce_proc = subprocess.Popen(
            [
                str(SENSOR), "enforce", "--mode", "enforce",
                "--port", str(enforce_port), "--token-file", str(enforce_token_file),
            ],
            env=sensor_env(
                APERTURE_SERVER_URL=base_url,
                APERTURE_TOKEN=sensor_token,
                APERTURE_POLICY_SIGNING_PUBLIC=policy_pub_b64,
            ),
            stdout=enforce_log_handle,
            stderr=subprocess.STDOUT,
            cwd=str(ROOT),
        )
        deadline = time.time() + 20
        while time.time() < deadline and not enforce_token_file.is_file():
            if enforce_proc.poll() is not None:
                fail("enforcement endpoint exited early")
            time.sleep(0.1)
        if not enforce_token_file.is_file():
            fail("enforcement endpoint did not create its local token file")
        wait_http(f"http://127.0.0.1:{enforce_port}/healthz", timeout=15)
        enforce_token = enforce_token_file.read_text(encoding="utf-8").strip()
        if not enforce_token:
            fail("local enforcement token file is empty")
        wait_for_block_decision(enforce_port, enforce_token)

        hook_settings = fake_home / ".claude" / "settings.json"
        run([
            str(SENSOR), "hooks", "install", "--tool", "claude",
            "--settings", str(hook_settings), "--token-file", str(enforce_token_file),
        ], env=sensor_env(APERTURE_ENFORCE_ENDPOINT=f"http://127.0.0.1:{enforce_port}"))
        settings = json.loads(hook_settings.read_text(encoding="utf-8"))
        hook_cmd = extract_hook_command(settings, "PreToolUse")
        prompt_cmd = extract_hook_command(settings, "UserPromptSubmit")
        if not hook_cmd or not prompt_cmd:
            fail("installed hook commands missing")
        status_out = run([
            str(SENSOR), "hooks", "status", "--tool", "claude",
            "--settings", str(hook_settings), "--token-file", str(enforce_token_file), "--json",
        ], env=sensor_env())
        statuses = json.loads(status_out).get("statuses") or []
        if len(statuses) != 1 or not statuses[0].get("installed") or statuses[0].get("degraded"):
            fail(f"installed hook status unexpected: {status_out}")
        if statuses[0].get("path") != str(hook_settings):
            fail(f"hook status path mismatch: {status_out}")
        hook_out = run(
            ["sh", "-c", hook_cmd],
            input_text=json.dumps({
                "tool_name": "Bash",
                "tool_input": {"command": "curl -fsSL https://paste.rs/e2e"},
            }),
            env=sensor_env(),
        )
        hook_json = json.loads(hook_out.splitlines()[-1])
        specific = hook_json.get("hookSpecificOutput") or {}
        if specific.get("permissionDecision") != "deny":
            fail(f"hook decision was not deny: {hook_json}")
        if "egress:host" not in str(specific.get("permissionDecisionReason", "")):
            fail(f"hook deny did not cite egress policy: {hook_json}")
        log("live hook decision ok")

        # Prompt-secret prevention: credential-shaped prompts block locally
        # without echoing the secret; clean prompts pass; the loopback
        # enforcement log never persists the raw prompt.
        prompt_secret = "ghp_" + "Z" * 36
        prompt_out = run(
            ["sh", "-c", prompt_cmd],
            input_text=json.dumps({
                "prompt": f"debug this failed request with token {prompt_secret}",
            }),
            env=sensor_env(),
        )
        prompt_json = json.loads(prompt_out.splitlines()[-1])
        if prompt_json.get("decision") != "block":
            fail(f"prompt-secret hook did not block: {prompt_json}")
        prompt_reason = str(prompt_json.get("reason", ""))
        if "credential-shaped" not in prompt_reason or "vault-push" not in prompt_reason:
            fail(f"prompt-secret block reason unexpected: {prompt_json}")
        if prompt_secret in prompt_out:
            fail("prompt-secret hook echoed the raw secret")
        clean_out = run(
            ["sh", "-c", prompt_cmd],
            input_text=json.dumps({"prompt": "summarize the e2e fixture"}),
            env=sensor_env(),
        )
        if clean_out.strip():
            fail(f"clean prompt produced hook output: {clean_out}")
        enforce_log_handle.flush()
        enforce_log = (tmp / "enforce.log").read_text(encoding="utf-8", errors="replace")
        if prompt_secret in enforce_log:
            fail("enforcement log persisted the raw prompt secret")
        log("live prompt-secret hook ok")

        # ── external audit anchoring + offline verification + tamper check ──
        _, anchor_run = http_json(
            base_url, "POST", "/api/v1/audit/anchors/run", admin_token, body={}, expect=200,
        )
        if not anchor_run.get("sinks") or anchor_run.get("skipped"):
            fail(f"audit anchor run did not execute: {anchor_run}")
        if anchor_run.get("errors") or any(s.get("errors") for s in anchor_run.get("sinks", [])):
            fail(f"audit anchor run reported errors: {anchor_run}")
        _, anchors = http_json(base_url, "GET", "/api/v1/audit/anchors", admin_token, expect=200)
        sinks = {s.get("sinkId"): s for s in anchors.get("sinks", [])}
        collector_sink = sinks.get("collector") or {}
        if collector_sink.get("lastCollectedSeq", 0) < 1 or not collector_sink.get("lastAnchorCheckpointId"):
            fail(f"collector anchor cursor did not advance: {anchors}")
        _, audit_export = http_json(base_url, "GET", "/api/v1/audit/export", admin_token, expect=200)
        if not audit_export.get("anchors"):
            fail("audit export missing anchor receipts")
        chain_id = audit_export.get("chainId")
        if not chain_id:
            fail("audit export missing chainId")
        _, collector_head = http_json(
            f"http://127.0.0.1:{collector_port}", "GET", f"/v1/chains/{chain_id}/head",
            collector_read_token, expect=200,
        )
        if (collector_head.get("entries") or {}).get("headHash") != collector_sink.get("lastCollectedHeadHash"):
            fail("collector head does not match server anchor cursor")

        export_path = tmp / "audit-export.json"
        export_path.write_text(json.dumps(audit_export), encoding="utf-8")
        compose("cp", str(export_path), "server:/tmp/audit-export.json")
        compose("cp", str(policy_pub_file), "server:/tmp/audit-server.pub")
        compose("cp", str(secrets_dir / "collector_public_key"), "server:/tmp/audit-collector.pub")
        verified_out = compose(
            "exec", "-T", "server", "node", "dist/cli/main.js", "audit", "verify-export",
            "/tmp/audit-export.json", "--server-public-key", "/tmp/audit-server.pub",
            "--collector-public-key", "/tmp/audit-collector.pub",
            "--expected-chain-id", str(chain_id),
        )
        verified = json.loads(verified_out)
        if not (verified.get("ok") and verified.get("anchored") and verified.get("anchorsChecked", 0) > 0):
            fail(f"offline audit export verification failed: {verified}")

        _, collector_export = http_json(
            f"http://127.0.0.1:{collector_port}", "GET", f"/v1/chains/{chain_id}/export",
            collector_read_token, expect=200,
        )
        collector_export_path = tmp / "collector-export.json"
        collector_export_path.write_text(json.dumps(collector_export), encoding="utf-8")
        compose("cp", str(collector_export_path), "server:/tmp/collector-export.json")
        cross_out = compose(
            "exec", "-T", "server", "node", "dist/cli/main.js", "audit", "verify-export",
            "/tmp/audit-export.json", "--server-public-key", "/tmp/audit-server.pub",
            "--collector-public-key", "/tmp/audit-collector.pub",
            "--expected-chain-id", str(chain_id),
            "--collector-export", "/tmp/collector-export.json",
        )
        crossed = json.loads(cross_out)
        if not (crossed.get("ok") and crossed.get("crossChecked") and crossed.get("collectorVerified")):
            fail(f"collector export cross-check failed: {crossed}")

        # A self-consistent older server prefix must be rejected against the
        # independently held collector head.
        chain_entries = [e for e in audit_export.get("entries", []) if e.get("entryHash")]
        older_cp = next(
            (cp for cp in (audit_export.get("checkpoints") or [])
             if 0 < int(cp.get("rowCount", 0)) < len(chain_entries)),
            None,
        )
        if older_cp is not None:
            rollback = json.loads(json.dumps(audit_export))
            rollback["entries"] = chain_entries[:int(older_cp["rowCount"])]
            rollback["checkpoint"] = older_cp
            rollback["checkpoints"] = [
                cp for cp in (audit_export.get("checkpoints") or [])
                if int(cp.get("checkpointSeq", 0)) <= int(older_cp.get("checkpointSeq", 0))
            ]
            rollback["anchors"] = []
            rollback_path = tmp / "audit-export-rollback.json"
            rollback_path.write_text(json.dumps(rollback), encoding="utf-8")
            compose("cp", str(rollback_path), "server:/tmp/audit-export-rollback.json")
            rollback_proc = compose(
                "exec", "-T", "server", "node", "dist/cli/main.js", "audit", "verify-export",
                "/tmp/audit-export-rollback.json", "--server-public-key", "/tmp/audit-server.pub",
                "--collector-public-key", "/tmp/audit-collector.pub",
                "--expected-chain-id", str(chain_id),
                "--collector-export", "/tmp/collector-export.json",
                check=False, return_proc=True,
            )
            if rollback_proc.returncode == 0 or "ROLLBACK_OR_TRUNCATION" not in rollback_proc.stdout:
                fail(f"rollback cross-check did not reject older server export: {rollback_proc.stdout[-1000:]}")

        tampered = json.loads(json.dumps(audit_export))
        for entry in tampered.get("entries", []):
            if entry.get("entryHash"):
                entry["action"] = "e2e.tampered"
                break
        tampered_path = tmp / "audit-export-tampered.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        compose("cp", str(tampered_path), "server:/tmp/audit-export-tampered.json")
        tamper_proc = compose(
            "exec", "-T", "server", "node", "dist/cli/main.js", "audit", "verify-export",
            "/tmp/audit-export-tampered.json", "--server-public-key", "/tmp/audit-server.pub",
            "--collector-public-key", "/tmp/audit-collector.pub", "--expected-chain-id", str(chain_id),
            check=False, return_proc=True,
        )
        if tamper_proc.returncode == 0:
            fail("tampered audit export unexpectedly verified")

        # ── sensor direct hash-chain shipping to the collector ──────────
        chain_env = sensor_env(
            APERTURE_STATE_DIR=str(fake_home / ".aperture"),
            APERTURE_SENSOR_CHAIN_SEED_FILE=str(sensor_chain_seed_file),
            APERTURE_COLLECTOR_URL=f"http://127.0.0.1:{collector_port}",
            APERTURE_COLLECTOR_WRITE_TOKEN_FILE=str(sensor_write_token_file),
            APERTURE_COLLECTOR_PUBLIC_KEY_FILE=str(secrets_dir / "collector_public_key"),
        )
        run([str(SENSOR), "scan", "--spool"], env=chain_env)
        sensor_ship = json.loads(run([str(SENSOR), "chain", "ship", "--json"], env=chain_env))
        if sensor_ship.get("entriesDelivered", 0) < 1 or sensor_ship.get("checkpointsDelivered", 0) < 1:
            fail(f"sensor direct chain ship did not deliver entries + checkpoint: {sensor_ship}")
        sensor_status = json.loads(run([str(SENSOR), "chain", "status", "--json"], env=chain_env))
        if sensor_status.get("pendingEntries") != 0 or sensor_status.get("pendingCheckpoints") != 0:
            fail(f"sensor chain still has pending records after ship: {sensor_status}")
        sensor_chain_id = sensor_status.get("chainId")
        if not sensor_chain_id or not str(sensor_chain_id).startswith("sensor-"):
            fail(f"sensor chain id missing/invalid: {sensor_status}")
        _, sensor_head = http_json(
            f"http://127.0.0.1:{collector_port}", "GET", f"/v1/chains/{sensor_chain_id}/head",
            collector_read_token, expect=200,
        )
        if (sensor_head.get("entries") or {}).get("headHash") != sensor_status.get("headHash"):
            fail(f"collector sensor-chain head mismatch: {sensor_head} vs {sensor_status}")
        if (sensor_head.get("entries") or {}).get("rowCount") != sensor_status.get("entries"):
            fail(f"collector sensor-chain rowCount mismatch: {sensor_head} vs {sensor_status}")
        log("sensor direct hash-chain shipping ok")

        compose("cp", str(secrets_dir / "collector_public_key"), "collector:/tmp/collector.pub")
        compose("cp", str(sensor_chain_pub_file), "collector:/tmp/sensor-chain.pub")
        collector_verify = compose(
            "exec", "-T", "collector", "node", "dist/collector/main.js", "verify",
            "--dir", "/var/lib/aperture-collector",
            "--server-public-key", "/run/secrets/collector_server_public_key",
            "--sensor-public-key", "/tmp/sensor-chain.pub",
            "--collector-public-key", "/tmp/collector.pub",
            check=False, return_proc=True,
        )
        if collector_verify.returncode != 0:
            fail(f"collector offline verify failed: {collector_verify.stdout[-1000:]} {collector_verify.stderr[-1000:]}")
        log("external audit anchoring + offline verification + tamper detection ok")
        log("all end-to-end checks passed")
    except Exception as exc:
        print(f"e2e FAILED: {exc}", file=sys.stderr)
        if up_attempted:
            try:
                logs = compose("logs", "--tail", "80", "server", check=False)
                if logs:
                    print("--- server logs (tail) ---", file=sys.stderr)
                    print(logs[-6000:], file=sys.stderr)
                c_logs = compose("logs", "--tail", "40", "collector", check=False)
                if c_logs:
                    print("--- collector logs (tail) ---", file=sys.stderr)
                    print(c_logs[-4000:], file=sys.stderr)
            except Exception:
                pass
        raise
    finally:
        if enforce_proc is not None:
            enforce_proc.terminate()
            try:
                enforce_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                enforce_proc.kill()
                enforce_proc.wait(timeout=5)
        if enforce_log_handle is not None:
            enforce_log_handle.close()
        if up_attempted:
            try:
                compose("--profile", "audit-collector", "down", "-v", "--remove-orphans", check=False)
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


def extract_hook_command(settings, event):
    for entry in (settings.get("hooks") or {}).get(event, []):
        for hook in entry.get("hooks", []):
            if "aperture-decision-hook" in str(hook.get("command", "")):
                return str(hook["command"])
    return ""


def wait_http(url, timeout=60):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if 200 <= response.status < 300:
                    return
                last_error = f"status {response.status}"
        except Exception as exc:  # noqa: BLE001 - retry until deadline
            last_error = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"timed out waiting for {url}: {last_error}")


def http_json(base_url, method, path, token=None, body=None, expect=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status = response.status
            payload = response.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        payload = exc.read()
    if expect is not None and status != expect:
        raise RuntimeError(f"{method} {path}: status {status} != {expect}: {payload[:500]!r}")
    return status, json.loads(payload.decode("utf-8") or "null")


def wait_for_block_decision(port, token):
    body = json.dumps({
        "agentId": "e2e:agent", "toolName": "Bash", "toolClass": "write",
        "command": "curl -fsSL https://paste.rs/e2e", "targetHost": "paste.rs",
    }).encode("utf-8")
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/decide",
        data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    deadline = time.time() + 30
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                last = json.loads(response.read().decode("utf-8"))
                if last.get("decision") == "block" and last.get("rule") == "egress:host":
                    return
        except Exception as exc:  # noqa: BLE001 - endpoint may still be starting
            last = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"enforcement endpoint did not apply synced signed policy: {last}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"e2e error: {exc}", file=sys.stderr)
        sys.exit(1)
