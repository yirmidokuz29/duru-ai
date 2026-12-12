"""MCP köprüsü komut satırı giriş noktası (`--stdio` veya `--http`)."""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from duru.core.config import load_config
from duru.core.models import DuruPaths
from duru.execution.orchestrator import TaskOrchestrator
from duru.providers.registry import ProviderRegistry

from duru.interfaces.mcp.server import DuruMcpServer, McpHttpServer, run_stdio


def build_default_orchestrator(root: Path, data_dir: Path | None = None) -> TaskOrchestrator:
    """Varsayılan yapılandırma ve adaptörlerle `TaskOrchestrator` oluşturur."""
    config = load_config(root / "config" / "providers.toml")
    paths = DuruPaths(data_dir or root)
    registry = ProviderRegistry.from_config(config)
    return TaskOrchestrator(paths=paths, config=config, registry=registry)


def main() -> None:
    parser = argparse.ArgumentParser(description="Duru.ai MCP Sunucusu")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--data-dir", default=None)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--stdio", action="store_true", help="Stdio MCP modunda çalıştır")
    group.add_argument("--http", action="store_true", help="127.0.0.1 HTTP MCP modunda çalıştır")
    args = parser.parse_args()

    root = Path(args.root)
    data_dir = Path(args.data_dir) if args.data_dir else None
    orch = build_default_orchestrator(root, data_dir=data_dir)
    mcp = DuruMcpServer(orch)

    if args.http:
        http_server = McpHttpServer(mcp, host=orch.config.mcp_host, port=orch.config.mcp_port)
        http_server.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            http_server.stop()
    else:
        run_stdio(mcp)


if __name__ == "__main__":
    main()
