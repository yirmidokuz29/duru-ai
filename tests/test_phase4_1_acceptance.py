"""Faz 4.1 kabul, okunamayan dosya güvenliği, MCP stdio UTF-8 ve eklenti paketi testleri."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from duru.core.models import TaskEnvelope
from duru.governance.redaction import redact_text
from duru.execution.verifier import VerificationRunner

REPO_ROOT = Path(__file__).resolve().parents[1]


class Phase41AcceptanceTests(unittest.TestCase):
    """Faz 4.1 güvenlik sertleştirmesi, MCP stdio ve ChatGPT Desktop eklenti testleri."""

    def test_tool_round_limit_checks_written_and_expected_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            output = ws / "result.txt"
            env = TaskEnvelope(
                title="Araç turu doğrulaması",
                goal="result.txt üret",
                workspace_path=str(ws),
                metadata={"expected_files": ["result.txt"]},
            )
            runner = VerificationRunner()
            for content, passed in ((None, False), (" \n", False), ("Sonuç", True)):
                with self.subTest(content=content):
                    if content is not None:
                        output.write_text(content, encoding="utf-8")
                    result = runner.verify(
                        env, ws, provider_reported_success=False, tool_round_files=["result.txt"]
                    )
                    self.assertEqual(result.passed, passed)
            result = runner.verify(env, ws, provider_reported_success=False, tool_round_files=[])
            self.assertFalse(result.passed)
            with patch.object(Path, "read_bytes", side_effect=PermissionError):
                result = runner.verify(
                    env, ws, provider_reported_success=False, tool_round_files=["result.txt"]
                )
            self.assertFalse(result.passed)

            ignored = ws / "__pycache__"
            ignored.mkdir()
            (ignored / "result.txt").write_text("test marker", encoding="utf-8")
            with patch("duru.execution.verifier.redact_text", side_effect=lambda text: text.replace("test marker", "***")):
                result = runner.verify(
                    env, ws,
                    provider_reported_success=False,
                    tool_round_files=["result.txt", "__pycache__/result.txt"],
                )
            self.assertFalse(result.passed)

    def test_p41_01_unreadable_file_fails_secret_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir(parents=True, exist_ok=True)
            locked = ws / "locked_secret.txt"
            locked.write_text("ok", encoding="utf-8")

            orig_read_bytes = Path.read_bytes

            def _fake_read_bytes(self: Path) -> bytes:
                if self.name == "locked_secret.txt":
                    raise PermissionError("Erişim engellendi")
                return orig_read_bytes(self)

            env = TaskEnvelope(
                title="Okunamayan dosya tarama testi",
                goal="Çalışma alanı doğrulaması",
                workspace_path=str(ws),
            )
            runner = VerificationRunner()
            with patch.object(Path, "read_bytes", _fake_read_bytes):
                summary = runner.verify(env, ws, provider_reported_success=True)

            self.assertFalse(summary.passed)
            hygiene = [c for c in summary.checks if c.name == "workspace_secret_hygiene"][0]
            self.assertFalse(hygiene.passed)
            self.assertIn("locked_secret.txt", hygiene.detail)

    def test_p41_02_unreadable_expected_file_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir(parents=True, exist_ok=True)
            target = ws / "DURU_TEST.txt"
            target.write_text("DURU_AI_CONNECTION_OK", encoding="utf-8")

            orig_read_bytes = Path.read_bytes

            def _fake_read_bytes(self: Path) -> bytes:
                if self.name == "DURU_TEST.txt":
                    raise OSError("Dosya okunamıyor")
                return orig_read_bytes(self)

            env = TaskEnvelope(
                title="Beklenen dosya okunabilirlik testi",
                goal="DURU_TEST.txt doğrula",
                workspace_path=str(ws),
                metadata={"expected_files": ["DURU_TEST.txt"]},
            )
            runner = VerificationRunner()
            with patch.object(Path, "read_bytes", _fake_read_bytes):
                summary = runner.verify(env, ws, provider_reported_success=True)

            self.assertFalse(summary.passed)
            expected_check = [c for c in summary.checks if c.name == "expected_files_exist"][0]
            self.assertFalse(expected_check.passed)
            self.assertIn("DURU_TEST.txt", expected_check.detail)

    def test_p41_03_binary_clean_passes_binary_with_secret_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir(parents=True, exist_ok=True)
            clean_bin = ws / "clean.bin"
            clean_bin.write_bytes(b"\x89PNG\r\n\x1a\n\x00\xff\xfe\xfdCLEAN_PAYLOAD")

            env = TaskEnvelope(
                title="Temiz ikili dosya testi",
                goal="Temiz binary kabul edilmeli",
                workspace_path=str(ws),
            )
            runner = VerificationRunner()
            clean_summary = runner.verify(env, ws, provider_reported_success=True)
            self.assertTrue(clean_summary.passed)

            dirty_bin = ws / "leak.bin"
            dirty_bin.write_bytes(b"\xff\xfe\x00nvapi-" b"dummySecretToken123456\x00\x99")
            dirty_summary = runner.verify(env, ws, provider_reported_success=True)
            self.assertFalse(dirty_summary.passed)
            hygiene = [c for c in dirty_summary.checks if c.name == "workspace_secret_hygiene"][0]
            self.assertFalse(hygiene.passed)
            self.assertIn("leak.bin", hygiene.detail)

    def test_p41_04_mcp_stdio_utf8_and_protocol_negotiation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env.pop("PYTHONUTF8", None)
            env.pop("PYTHONIOENCODING", None)
            src_path = str(REPO_ROOT / "src")
            env["PYTHONPATH"] = (
                f"{src_path}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path
            )

            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}},
                {"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "get_system_status", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "get_provider_status", "arguments": {}},
                },
            ]
            stdin_payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in requests) + "\n"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import duru.operations, runpy; runpy.run_module('duru.interfaces.mcp', run_name='__main__')",
                    "--root",
                    str(REPO_ROOT),
                    "--data-dir",
                    tmp,
                    "--stdio",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                input=stdin_payload.encode("utf-8"),
                capture_output=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
            lines = [
                json.loads(line)
                for line in proc.stdout.decode("utf-8").splitlines()
                if line.strip()
            ]
            # notifications/* yanıt üretmemeli -> 5 yanıt beklenir (id 1..5)
            self.assertEqual(len(lines), 5)
            by_id = {item["id"]: item for item in lines}

            self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(by_id[2]["result"], {"resources": []})
            tool_names = {t["name"] for t in by_id[3]["result"]["tools"]}
            self.assertEqual(len(tool_names), 8)
            self.assertTrue(by_id[4]["result"]["structuredContent"]["ok"])
            self.assertTrue(by_id[5]["result"]["structuredContent"]["ok"])
            providers = by_id[5]["result"]["structuredContent"]["providers"]
            provider_ids = [p["id"] for p in providers]
            self.assertNotIn("antigravity_g035", provider_ids)
            self.assertNotIn("codex_plus", provider_ids)
            self.assertIn("antigravity_g082", provider_ids)
            self.assertIn("nvidia_nim", provider_ids)

    def test_p41_05_chatgpt_plugin_manifests_valid(self) -> None:
        plugin_root = REPO_ROOT / "plugins" / "chatgpt"
        marketplace_path = plugin_root / ".agents" / "plugins" / "marketplace.json"
        pkg_dir = plugin_root / "plugins" / "duru-ai"

        required_files = [
            marketplace_path,
            pkg_dir / "plugin.json",
            pkg_dir / "mcp.json",
            pkg_dir / ".mcp.json",
            pkg_dir / "skills" / "duru-ai" / "SKILL.md",
        ]
        for path in required_files:
            self.assertTrue(path.is_file(), f"Eksik eklenti dosyası: {path}")

        marketplace = json.loads(marketplace_path.read_text(encoding="utf-8"))
        self.assertEqual(marketplace["name"], "duru-local-marketplace")
        self.assertEqual(marketplace["plugins"][0]["name"], "duru-ai")
        self.assertEqual(marketplace["plugins"][0]["source"]["path"], "./plugins/duru-ai")

        root_manifest = json.loads((pkg_dir / "plugin.json").read_text(encoding="utf-8"))
        for manifest in (root_manifest,):
            self.assertEqual(manifest["name"], "duru-ai")
            for key in ("skills", "mcpServers"):
                val = str(manifest[key])
                self.assertTrue(val.startswith("./"), f"Göreli yol ./ ile başlamalı: {val}")
                self.assertNotIn("..", val)

        iface = root_manifest["extensions"]["com.openai"]["interface"]
        self.assertLessEqual(len(iface["shortDescription"]), 30)
        self.assertTrue(root_manifest["extensions"]["com.openai"]["requires_local_executor"])

        for mcp_file in (pkg_dir / "mcp.json", pkg_dir / ".mcp.json"):
            raw = mcp_file.read_text(encoding="utf-8")
            self.assertEqual(raw, redact_text(raw))
            mcp_data = json.loads(raw)
            srv = mcp_data["mcpServers"]["duru_ai"]
            self.assertEqual(srv["type"], "stdio")
            self.assertEqual(srv["tools"]["submit_task"]["approval_mode"], "prompt")
            self.assertEqual(srv["tools"]["cancel_task"]["approval_mode"], "prompt")

        self.assertTrue((pkg_dir / "README.md").is_file())
        self.assertTrue((pkg_dir / "skills" / "duru-ai" / "SKILL.md").read_text(encoding="utf-8").strip())


if __name__ == "__main__":
    unittest.main()
