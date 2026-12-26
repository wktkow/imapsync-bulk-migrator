"""Zero-SDK-bloat, provider-agnostic LLM client over `requests` with strict secret redaction."""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import re
import urllib.parse
from typing import Any

import requests

from mailmigrate.email_utils import canonical_hostname
from mailmigrate.errors import ConfigError, ErrorCode, RemoteApiError
from mailmigrate.redaction import redact_text, sanitize_log_text


def _validate_ai_base_url(url: str) -> str:
    """Enforce https:// for remote AI endpoints; allow http:// only on loopback (e.g. Ollama)."""
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in cleaned):
        raise ConfigError(
            "AI base URL contains invalid whitespace or control characters",
            code=ErrorCode.INVALID_ARGS,
        )
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise ConfigError(f"AI base URL is malformed: {exc}", code=ErrorCode.INVALID_ARGS) from None
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"https", "http"} or not parsed.hostname:
        raise ConfigError(
            f"AI base URL must be a valid https:// (or loopback http://) URL; got {cleaned!r}",
            code=ErrorCode.INVALID_ARGS,
        )
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(
            "AI base URL must not embed credentials; pass API keys via environment variables",
            code=ErrorCode.CONFIG_INVALID,
        )
    if "?" in cleaned or "#" in cleaned or parsed.query or parsed.fragment:
        raise ConfigError(
            "AI base URL must not include query parameters or URL fragments",
            code=ErrorCode.INVALID_ARGS,
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"AI base URL has an invalid port: {exc}", code=ErrorCode.INVALID_ARGS) from None
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"AI base URL port must be between 1 and 65535 (got {port})", code=ErrorCode.INVALID_ARGS)
    host = parsed.hostname.lower()
    is_ip = False
    is_loopback = host == "localhost"
    try:
        ip_obj = ipaddress.ip_address(host)
        is_ip = True
        is_loopback = ip_obj.is_loopback
    except ValueError:
        pass
    if not is_ip:
        try:
            canonical_hostname(host, context="AI base URL host")
        except ConfigError as exc:
            raise ConfigError(
                f"AI base URL has an invalid host {parsed.hostname!r}",
                code=ErrorCode.INVALID_ARGS,
            ) from exc
    if scheme == "http" and not is_loopback:
        raise ConfigError(
            f"Refusing cleartext http:// AI base URL for non-loopback host {parsed.hostname!r}; use https://",
            code=ErrorCode.CONFIG_INVALID,
            fix_hint="Use https:// for remote LLM endpoints, or http://localhost:<port> for local models.",
        )
    return cleaned.rstrip("/")


@dataclasses.dataclass(frozen=True)
class AiBackendConfig:
    provider: str  # gemini | openai | anthropic
    model: str
    api_key: str
    base_url: str | None = None
    timeout_sec: float = 45.0

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "configured": bool(self.api_key or (self.provider == "openai" and self.base_url)),
        }


def detect_ai_backend(
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> AiBackendConfig | None:
    """Auto-detect an LLM backend from explicit overrides or standard environment variables."""
    explicit_provider = (provider or os.environ.get("AI_PROVIDER") or "").strip().lower()
    provider_was_explicit = bool(explicit_provider)
    if explicit_provider and explicit_provider not in {"gemini", "openai", "anthropic"}:
        raise ConfigError(
            f"Unsupported AI provider {explicit_provider!r}; expected gemini, openai, or anthropic",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Use --ai-provider gemini|openai|anthropic or omit to auto-detect.",
        )
    env_model = (model or os.environ.get("AI_MODEL") or "").strip()
    raw_base = (base_url or os.environ.get("AI_BASE_URL") or "").strip() or None
    env_base = _validate_ai_base_url(raw_base) if raw_base else None
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    generic_key = os.environ.get("AI_API_KEY", "").strip()

    base_host = (urllib.parse.urlsplit(env_base).hostname or "").lower() if env_base else ""

    # Whenever --ai-base-url OR AI_BASE_URL is set (without explicit provider), infer provider from host
    # so third-party / local OpenAI-compatible URLs never hijack GEMINI_API_KEY or fail on Anthropic URLs!
    if not explicit_provider and env_base:
        if base_host == "generativelanguage.googleapis.com" or base_host.endswith(".generativelanguage.googleapis.com"):
            explicit_provider = "gemini"
        elif base_host == "api.anthropic.com":
            explicit_provider = "anthropic"
        else:
            explicit_provider = "openai"

    if explicit_provider == "gemini" or (not explicit_provider and gemini_key):
        is_official_gemini = not env_base or base_host == "generativelanguage.googleapis.com" or base_host.endswith(".generativelanguage.googleapis.com")
        key = (gemini_key or generic_key) if is_official_gemini else (generic_key or (gemini_key if provider_was_explicit else ""))
        if key:
            return AiBackendConfig(
                provider="gemini",
                model=env_model or "gemini-2.5-flash",
                api_key=key,
                base_url=env_base or "https://generativelanguage.googleapis.com/v1beta",
            )
    if explicit_provider == "openai" or (
        not explicit_provider and (openai_key or generic_key or env_base)
    ):
        is_official_openai = not env_base or base_host == "api.openai.com"
        if is_official_openai:
            key = openai_key or generic_key
        else:
            # Never leak OPENAI_API_KEY to a third-party or local base URL unless AI_PROVIDER=openai was explicit!
            key = generic_key or (openai_key if provider_was_explicit else "")
        if key or (env_base and not is_official_openai):
            return AiBackendConfig(
                provider="openai",
                model=env_model or "gpt-4o-mini",
                api_key=key,
                base_url=(env_base or "https://api.openai.com/v1").rstrip("/"),
            )
    if explicit_provider == "anthropic" or (not explicit_provider and anthropic_key):
        is_official_anthropic = not env_base or base_host == "api.anthropic.com"
        key = (anthropic_key or generic_key) if is_official_anthropic else (generic_key or (anthropic_key if provider_was_explicit else ""))
        if key:
            return AiBackendConfig(
                provider="anthropic",
                model=env_model or "claude-3-5-haiku-latest",
                api_key=key,
                base_url=(env_base or "https://api.anthropic.com/v1").rstrip("/"),
            )

    if explicit_provider:
        key_hint = {
            "gemini": "GEMINI_API_KEY",
            "openai": "OPENAI_API_KEY (or --ai-base-url for local OpenAI-compatible endpoints)",
            "anthropic": "ANTHROPIC_API_KEY",
        }[explicit_provider]
        raise ConfigError(
            f"AI provider {explicit_provider!r} was explicitly selected, but no API key is configured",
            code=ErrorCode.CONFIG_INVALID,
            fix_hint=f"Set {key_hint} or AI_API_KEY, or rerun with --offline.",
        )
    return None


def _extract_json_block(text: str) -> Any:
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*\n(.*?)\n```", cleaned, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        cleaned = fence.group(1).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # Handle LLMs (e.g. Anthropic / local models) that wrap JSON with brief prose preamble/postamble
        decoder = json.JSONDecoder()
        for idx, ch in enumerate(cleaned):
            if ch == "{":
                try:
                    obj, _ = decoder.raw_decode(cleaned, idx)
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError:
                    continue
        raise


class AiClient:
    """Minimal JSON-structured completion client with mandatory pre-send secret redaction."""

    def __init__(self, config: AiBackendConfig, *, session: Any | None = None) -> None:
        if config.base_url:
            config = dataclasses.replace(config, base_url=_validate_ai_base_url(config.base_url))
        self.config = config
        self._session = session

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Request a structured JSON object from the configured LLM (redacts all prompts first)."""
        safe_system = redact_text(system_prompt)
        safe_user = redact_text(user_prompt)

        if self.config.provider == "gemini":
            text = self._call_gemini(safe_system, safe_user)
        elif self.config.provider == "openai":
            text = self._call_openai(safe_system, safe_user)
        elif self.config.provider == "anthropic":
            text = self._call_anthropic(safe_system, safe_user)
        else:
            raise RemoteApiError(
                f"Unsupported AI provider: {self.config.provider!r}",
                code=ErrorCode.AI_PROVIDER_ERROR,
            )

        try:
            parsed = _extract_json_block(text)
        except Exception as exc:
            raise RemoteApiError(
                f"AI provider ({self.config.provider}) did not return valid JSON: {exc}",
                code=ErrorCode.AI_PROVIDER_ERROR,
                fix_hint="Retry the command or run with --offline for deterministic generation.",
            ) from exc
        if not isinstance(parsed, dict):
            raise RemoteApiError(
                f"AI provider ({self.config.provider}) returned JSON of type {type(parsed).__name__}; expected object",
                code=ErrorCode.AI_PROVIDER_ERROR,
            )
        return parsed

    def _post(self, url: str, *, headers: dict[str, str], payload: dict[str, Any], params: dict[str, str] | None = None) -> dict[str, Any]:
        sess = self._session if self._session is not None else requests.Session()
        close_after = self._session is None
        try:
            resp = sess.post(
                url,
                headers=headers,
                params=params,
                json=payload,
                timeout=self.config.timeout_sec,
                allow_redirects=False,
            )
            if 300 <= resp.status_code < 400:
                raise RemoteApiError(
                    f"AI provider {self.config.provider} rejected redirect (HTTP {resp.status_code})",
                    code=ErrorCode.AI_PROVIDER_ERROR,
                    status_code=resp.status_code,
                    fix_hint="Check your AI_BASE_URL / --ai-base-url endpoint.",
                )
            if resp.status_code >= 400:
                detail = ""

                def _scrub(text: str) -> str:
                    cleaned = text.replace(self.config.api_key, "[REDACTED]") if self.config.api_key else text
                    return sanitize_log_text(cleaned)[:180]

                try:
                    err_json = resp.json()
                    if isinstance(err_json, dict):
                        err_obj = err_json.get("error")
                        if isinstance(err_obj, dict) and err_obj.get("message"):
                            detail = f" ({_scrub(str(err_obj['message']))})"
                        elif isinstance(err_obj, str):
                            detail = f" ({_scrub(err_obj)})"
                except Exception:
                    raw_txt = getattr(resp, "text", "")
                    if isinstance(raw_txt, str) and raw_txt.strip():
                        detail = f" ({_scrub(raw_txt.strip())})"
                err_msg = f"AI provider {self.config.provider} failed: HTTP {resp.status_code}{detail}"
                if self.config.api_key:
                    err_msg = err_msg.replace(self.config.api_key, "[REDACTED]")
                raise RemoteApiError(
                    redact_text(err_msg),
                    code=ErrorCode.AI_PROVIDER_ERROR,
                    status_code=resp.status_code,
                    retryable=resp.status_code in {429, 500, 502, 503, 504},
                    fix_hint="Verify your AI API key/model or rerun with --offline.",
                )
            resp_json = resp.json()
            if not isinstance(resp_json, dict):
                raise RemoteApiError(
                    f"AI provider {self.config.provider} returned unexpected JSON type {type(resp_json).__name__}; expected object",
                    code=ErrorCode.AI_PROVIDER_ERROR,
                    fix_hint="Check your AI_BASE_URL / --ai-base-url endpoint or rerun with --offline.",
                )
            return resp_json
        except RemoteApiError:
            raise
        except Exception as exc:
            err_msg = f"AI provider {self.config.provider} request failed: {type(exc).__name__}"
            if self.config.api_key:
                err_msg = err_msg.replace(self.config.api_key, "[REDACTED]")
            raise RemoteApiError(
                redact_text(err_msg),
                code=ErrorCode.AI_PROVIDER_ERROR,
                fix_hint="Check network access or rerun with --offline.",
            ) from None
        finally:
            if close_after and hasattr(sess, "close"):
                sess.close()

    def _call_gemini(self, system_prompt: str, user_prompt: str) -> str:
        base = (self.config.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        enc_model = urllib.parse.quote(self.config.model, safe="")
        url = f"{base}/models/{enc_model}:generateContent"
        data = self._post(
            url,
            headers={"Content-Type": "application/json", "x-goog-api-key": self.config.api_key},
            payload={
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
            },
        )
        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
            raise RemoteApiError("Gemini returned malformed or empty candidates", code=ErrorCode.AI_PROVIDER_ERROR)
        content = candidates[0].get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            raise RemoteApiError("Gemini response candidate is missing content.parts", code=ErrorCode.AI_PROVIDER_ERROR)
        return "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict))

    def _call_openai(self, system_prompt: str, user_prompt: str) -> str:
        base = (self.config.base_url or "https://api.openai.com/v1").rstrip("/")
        url = f"{base}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        data = self._post(
            url,
            headers=headers,
            payload={
                "model": self.config.model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise RemoteApiError("OpenAI-compatible endpoint returned malformed or empty choices", code=ErrorCode.AI_PROVIDER_ERROR)
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise RemoteApiError("OpenAI-compatible endpoint choice is missing message object", code=ErrorCode.AI_PROVIDER_ERROR)
        return str(message.get("content") or "")

    def _call_anthropic(self, system_prompt: str, user_prompt: str) -> str:
        base = (self.config.base_url or "https://api.anthropic.com/v1").rstrip("/")
        url = f"{base}/messages"
        data = self._post(
            url,
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.config.api_key,
                "anthropic-version": "2023-06-01",
            },
            payload={
                "model": self.config.model,
                "max_tokens": 2048,
                "temperature": 0.1,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            },
        )
        blocks = data.get("content")
        if not isinstance(blocks, list):
            raise RemoteApiError("Anthropic returned malformed or empty content blocks", code=ErrorCode.AI_PROVIDER_ERROR)
        return "".join(str(b.get("text") or "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
