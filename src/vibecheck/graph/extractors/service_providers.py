"""Provider identification and URL helpers."""

from __future__ import annotations

from urllib.parse import urlsplit

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs")
_PROVIDER_ROOT_SERVICES = {
    "anthropic": "anthropic",
    "gemini": "gemini",
    "openai": "openai",
    "replicate": "replicate",
    "stripe": "stripe",
}
_PROVIDER_CLASS_SERVICES = {
    "anthropic": "anthropic",
    "asyncanthropic": "anthropic",
    "asyncopenai": "openai",
    "generativemodel": "gemini",
    "googlegenerativeai": "gemini",
    "openai": "openai",
    "replicate": "replicate",
    "stripe": "stripe",
}
_GOOGLE_SDK_PREFIXES = ("google.generativeai", "google.genai")
_PROVIDER_CLASSES = tuple(
    name
    for name in (
        "Anthropic",
        "AsyncAnthropic",
        "AsyncOpenAI",
        "GenerativeModel",
        "GoogleGenerativeAI",
        "OpenAI",
        "Replicate",
        "Stripe",
    )
)
_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "request"})
_JS_HTTP_CLIENTS = frozenset({"fetch", "axios", "got", "ky", "request"})

def _provider_from_module(module: str) -> str:
    normalized = module.strip().lower()
    root, _, _rest = normalized.partition(".")
    provider = _PROVIDER_ROOT_SERVICES.get(root)
    if provider is not None:
        return provider
    if any(
        normalized == prefix or normalized.startswith(f"{prefix}.")
        for prefix in _GOOGLE_SDK_PREFIXES
    ):
        return "gemini"
    return "unknown"


def _provider_from_local_name(name: str) -> str:
    normalized = name.strip().lower()
    provider = _PROVIDER_CLASS_SERVICES.get(normalized)
    if provider is not None:
        return provider
    return _provider_from_module(normalized)


def _provider_for_callee(callee: str, aliases: dict[str, str]) -> str:
    if not callee:
        return "unknown"
    head = callee.split(".", 1)[0].lower()
    if head in aliases:
        return aliases[head]
    provider = _PROVIDER_CLASS_SERVICES.get(head)
    if provider is not None:
        return provider
    return _provider_from_module(callee)


def _host_from_url(raw: str) -> str:
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return ""
    return (parsed.hostname or "").lower()
