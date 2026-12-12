"""Duru.ai birleşik çalışma zamanı yöneticisi (`DuruRuntime`).

Amaç:
    Çekirdek görev motorunu (`TaskOrchestrator`), `tasks/inbox` kuyruk
    işçisini, yerel Dashboard'u (`127.0.0.1`) ve yerel MCP HTTP sunucusunu
    (`127.0.0.1`) tek bir süreç altında başlatmak; çift başlatmayı engellemek
    ve yeniden başlatmada önceki görev ile checkpoint kayıtlarını korumak.

Çalışma Biçimi:
    - `memory/duru_runtime.lock` (`O_CREAT|O_EXCL`) ve `memory/duru_runtime.pid`
      ile tek örnek (single-instance) kilidi tutar.
    - Açılışta `recover_interrupted_tasks()` çalıştırır.
    - Windows başlangıcına otomatik kayıt yapmaz.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import threading
import time
from pathlib import Path

from duru.interfaces.dashboard.server import DashboardServer
from duru.interfaces.mcp.server import DuruMcpServer, McpHttpServer
from duru.providers.registry import ProviderRegistry

from duru.core.config import SystemConfig, load_config
from duru.core.errors import DuruError, WorkspaceLockConflictError
from duru.core.models import (
    DuruPaths,
    LIVE_RUNTIME_MODES,
    RuntimeMode,
    TaskStatus,
    validate_runtime_mode,
)
from duru.execution.orchestrator import TaskOrchestrator
from duru.data.task_store import write_json_atomic


class RuntimeAlreadyRunningError(DuruError):
    """Duru.ai zaten başka bir süreçte çalışırken ikinci kez başlatıldığında fırlatılır."""


def _is_pid_alive(pid: int) -> bool:
    """İşletim sisteminde belirtilen PID'nin hâlâ çalışıp çalışmadığını denetler."""
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class DuruRuntime:
    """Çekirdek motor + işçi + yerel Dashboard + yerel MCP HTTP sunucusu."""

    def __init__(
        self,
        *,
        root: Path,
        data_dir: Path | None = None,
        config_path: Path | None = None,
        registry: ProviderRegistry | None = None,
        start_worker: bool = True,
        poll_interval_seconds: float = 0.5,
        runtime_mode: RuntimeMode | str = RuntimeMode.STAGING,
        approval_authority: object | None = None,
        pin_store_path: Path | None = None,
        skill_registry: object | None = None,
    ) -> None:
        self.root = root
        self._runtime_mode = validate_runtime_mode(runtime_mode)
        self.config_path = config_path or (root / "config" / "providers.toml")
        self.config: SystemConfig = load_config(self.config_path)
        self.paths = DuruPaths(data_dir or root)
        self.paths.ensure_dirs()

        if registry is None:
            registry = ProviderRegistry.from_config(self.config)
        self.registry = registry

        self.orchestrator = TaskOrchestrator(
            paths=self.paths,
            config=self.config,
            registry=self.registry,
            skill_registry=skill_registry,
            approval_authority=approval_authority,
        )
        self.mcp_server = DuruMcpServer(self.orchestrator)
        self.mcp_http = McpHttpServer(
            self.mcp_server,
            host=self.config.mcp_host,
            port=self.config.mcp_port,
        )
        self.dashboard = DashboardServer(
            self.orchestrator,
            config_path=self.config_path,
            host=self.config.dashboard_host,
            port=self.config.dashboard_port,
            skill_registry=skill_registry,
            approval_authority=approval_authority,
            pin_store_path=pin_store_path,
            runtime_mode=self._runtime_mode,
        )

        self._start_worker = start_worker
        self._poll_interval = max(0.1, float(poll_interval_seconds))
        self._stop_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._lock_path = self.paths.memory_dir / "duru_runtime.lock"
        self._pid_path = self.paths.memory_dir / "duru_runtime.pid"
        self._ports_path = self.paths.memory_dir / "duru_runtime_ports.json"
        self._started = False

    @property
    def runtime_mode(self) -> RuntimeMode:
        """Salt-okunur çalışma zamanı ortam modu (canlı çalışma sırasında değiştirilemez)."""
        return self._runtime_mode

    def _acquire_single_instance(self) -> None:
        if self._pid_path.is_file():
            try:
                old_pid = int(self._pid_path.read_text(encoding="utf-8").strip())
            except ValueError:
                old_pid = -1
            if old_pid > 0 and _is_pid_alive(old_pid):
                raise RuntimeAlreadyRunningError(
                    f"Duru.ai zaten çalışıyor (PID={old_pid}). Çift başlatma engellendi."
                )
            self._pid_path.unlink(missing_ok=True)
            self._lock_path.unlink(missing_ok=True)

        try:
            fd = os.open(str(self._lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError as exc:
            raise RuntimeAlreadyRunningError(
                "Duru.ai çalışma zamanı kilidi zaten aktif. Çift başlatma engellendi."
            ) from exc
        try:
            os.write(fd, str(os.getpid()).encode("utf-8"))
        finally:
            os.close(fd)
        self._pid_path.write_text(str(os.getpid()), encoding="utf-8")

    def _release_single_instance(self) -> None:
        self._pid_path.unlink(missing_ok=True)
        self._lock_path.unlink(missing_ok=True)
        self._ports_path.unlink(missing_ok=True)

    def start(self) -> None:
        """Çalışma zamanını başlatır ve önceki kapanmadan kalan görevleri kurtarır."""
        if self._started:
            return
        self._acquire_single_instance()
        try:
            recovered = self.orchestrator.recover_interrupted_tasks()
            auth_recovered: list[str] = []
            for entry, adapter in self.registry.iter_eligible(
                self.config, allow_paid=self.config.allow_paid
            ):
                state = self.orchestrator.circuit_breaker.get_state(entry.id)
                if state.status.value == "AUTH_BLOCKED":
                    try:
                        if adapter.health_check():
                            self.orchestrator.circuit_breaker.reset_provider(entry.id)
                            auth_recovered.append(entry.id)
                            self.orchestrator.audit.log(
                                "provider_auth_recovered",
                                provider_id=entry.id,
                                details={"trigger": "runtime_startup"},
                            )
                    except Exception:
                        pass
            self.orchestrator.audit.log(
                "runtime_started",
                details={
                    "pid": os.getpid(),
                    "recovered_tasks": recovered,
                    "auth_recovered_providers": auth_recovered,
                },
            )
            self.dashboard.start()
            self.mcp_http.start()
            write_json_atomic(
                self._ports_path,
                {
                    "pid": os.getpid(),
                    "dashboard_host": self.config.dashboard_host,
                    "dashboard_port": self.dashboard.port,
                    "mcp_host": self.config.mcp_host,
                    "mcp_port": self.mcp_http.port,
                    "heartbeat_epoch": time.time(),
                },
            )
            self._stop_event.clear()
            if self._start_worker:
                self._worker_thread = threading.Thread(
                    target=self._worker_loop, name="duru-queue-worker", daemon=True
                )
                self._worker_thread.start()
            self._started = True
        except Exception:
            self.mcp_http.stop()
            self.dashboard.stop()
            self._release_single_instance()
            raise

    def _worker_loop(self) -> None:
        last_hb = 0.0
        while not self._stop_event.is_set():
            now = time.time()
            if now - last_hb >= 3.0:
                try:
                    write_json_atomic(
                        self._ports_path,
                        {
                            "pid": os.getpid(),
                            "dashboard_host": self.config.dashboard_host,
                            "dashboard_port": self.dashboard.port,
                            "mcp_host": self.config.mcp_host,
                            "mcp_port": self.mcp_http.port,
                            "heartbeat_epoch": now,
                        },
                    )
                    last_hb = now
                except Exception:
                    pass
            try:
                self.orchestrator.ingest_inbox()
                self.orchestrator.plans.advance()
                queued = self.orchestrator.task_store.list_tasks(
                    status=TaskStatus.QUEUED.value, limit=10
                )
                recovered = self.orchestrator.task_store.list_tasks(
                    status=TaskStatus.RECOVERED_QUEUED.value, limit=10
                )
                for item in [*recovered, *queued]:
                    if self._stop_event.is_set():
                        break
                    try:
                        self.orchestrator.run_task(str(item["task_id"]))
                    except WorkspaceLockConflictError:
                        continue
                    except Exception:
                        continue
            except Exception:
                pass
            self._stop_event.wait(self._poll_interval)

    def stop(self) -> None:
        """Tüm bileşenleri ve tekil örnek kilitlerini temiz biçimde kapatır."""
        if not self._started:
            return
        self._stop_event.set()
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=3.0)
            self._worker_thread = None
        self.mcp_http.stop()
        self.dashboard.stop()
        self.orchestrator.audit.log("runtime_stopped", details={"pid": os.getpid()})
        self._release_single_instance()
        self._started = False


def build_arg_parser() -> argparse.ArgumentParser:
    """Canlı CLI argüman ayrıştırıcısını oluşturur (`test` modu CLI'den seçilemez)."""
    parser = argparse.ArgumentParser(description="Duru.ai Çalışma Zamanı")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--config", default=None)
    parser.add_argument(
        "--runtime-mode",
        default=RuntimeMode.STAGING.value,
        choices=(RuntimeMode.STAGING.value, RuntimeMode.PRODUCTION.value),
    )
    parser.add_argument("--pin-store", default=None)
    parser.add_argument("--no-worker", action="store_true")
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    runtime = DuruRuntime(
        root=Path(args.root),
        data_dir=Path(args.data_dir) if args.data_dir else None,
        config_path=Path(args.config) if args.config else None,
        start_worker=not args.no_worker,
        runtime_mode=args.runtime_mode,
        pin_store_path=Path(args.pin_store) if args.pin_store else None,
    )
    stop_flag = threading.Event()

    def _handle_sig(_signum: int, _frame: object) -> None:
        stop_flag.set()

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    runtime.start()
    try:
        while not stop_flag.is_set():
            stop_flag.wait(0.5)
    finally:
        runtime.stop()


if __name__ == "__main__":
    main()
