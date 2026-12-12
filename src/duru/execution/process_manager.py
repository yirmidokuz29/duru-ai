"""Yönetilen alt süreç çalıştırıcı (`ManagedSubprocessRunner`).

Amaç:
    `agy` ve `codex` gibi CLI sağlayıcı süreçlerini `shell=False` ile güvenli
    biçimde başlatmak, zaman aşımı durumunda alt süreç ağacını tamamen
    sonlandırmak ve önceki sağlayıcının çalışan süreçleri tamamen bitmeden
    sonraki sağlayıcıya geçilmemesini garanti altına almak.

Çalışma Biçimi:
    Windows'ta `CREATE_NEW_PROCESS_GROUP` bayrağıyla izole süreç grubu açar.
    Zaman aşımı veya iptal durumunda önce `terminate()`, ardından gerekirse
    `taskkill /F /T /PID <pid>` + `kill()` ve `wait()` çağrısıyla sürecin
    işletim sisteminde tamamen sonlandığını doğrular.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from duru.governance.redaction import redact_text


@dataclass(frozen=True, slots=True)
class ProcessResult:
    """Tamamlanmış veya zaman aşımına uğramış alt sürecin sonucu."""

    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    pid: int | None
    terminated_cleanly: bool


class ManagedSubprocessRunner:
    """`shell=False` zorunlu, timeout ve ağaç temizliği garantili süreç çalıştırıcı."""

    def run(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 300.0,
        stdin_text: str | None = None,
    ) -> ProcessResult:
        """Verilen komutu çalıştırır; zaman aşımında süreç ağacını tamamen sonlandırır."""
        if not args:
            raise ValueError("Çalıştırılacak komut listesi boş olamaz.")

        started = time.monotonic()
        creationflags = 0
        if os.name == "nt" and hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

        proc = subprocess.Popen(
            list(args),
            cwd=str(cwd),
            env=dict(env) if env is not None else None,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            creationflags=creationflags,
        )

        timed_out = False
        terminated_cleanly = True
        try:
            stdout_raw, stderr_raw = proc.communicate(
                input=stdin_text,
                timeout=max(0.05, float(timeout_seconds)),
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            terminated_cleanly = _terminate_process_tree(proc)
            try:
                stdout_raw, stderr_raw = proc.communicate(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout_raw, stderr_raw = proc.communicate()

        duration = round(time.monotonic() - started, 4)
        return ProcessResult(
            exit_code=proc.returncode,
            stdout=redact_text(stdout_raw or ""),
            stderr=redact_text(stderr_raw or ""),
            timed_out=timed_out,
            duration_seconds=duration,
            pid=proc.pid,
            terminated_cleanly=terminated_cleanly and proc.poll() is not None,
        )


def _terminate_process_tree(proc: subprocess.Popen[str]) -> bool:
    """Alt süreç ağacını işletim sistemine uygun şekilde tamamen sonlandırır."""
    if proc.poll() is not None:
        return True

    if os.name == "nt":
        # Alt süreçleri de kapatmak için taskkill /F /T /PID kullan.
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
                shell=False,
            )
        except OSError:
            pass

    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
                proc.wait(timeout=3.0)
            except (OSError, subprocess.TimeoutExpired):
                return False

    return proc.poll() is not None
