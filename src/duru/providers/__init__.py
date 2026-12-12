"""Duru.ai sağlayıcı eklenti paketi."""

from duru.providers.antigravity_cli import AntigravityG082Adapter, parse_agy_error, resolve_agy_binary
from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.nvidia_nim import (
    DEFAULT_CODING_MODELS,
    NVIDIA_DEFAULT_BASE_URL,
    HttpTransportResponse,
    NvidiaNimAdapter,
    classify_nvidia_http_error,
    parse_retry_after,
)
from duru.core.protocols import ToolExecutor  # injected via Composition Root
from duru.providers.placeholders import (
    AntigravityG082Placeholder,
    NvidiaNimPlaceholder,
    OllamaLocalPlaceholder,
)
from duru.providers.registry import ProviderRegistry

__all__ = [
    "AntigravityG082Adapter",
    "AntigravityG082Placeholder",
    "DEFAULT_CODING_MODELS",
    "HttpTransportResponse",
    "MockProvider",
    "NVIDIA_DEFAULT_BASE_URL",
    "NvidiaNimAdapter",
    "NvidiaNimPlaceholder",
    "OllamaLocalPlaceholder",
    "ProviderAdapter",
    "ProviderCapabilities",
    "ProviderExecutionResult",
    "ProviderRegistry",
    "ScriptedAction",
    "classify_nvidia_http_error",
    "parse_agy_error",
    "parse_retry_after",
    "resolve_agy_binary",
]
