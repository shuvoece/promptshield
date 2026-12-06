"""OpenAI-compatible firewall proxy.

Point any OpenAI-compatible client at this proxy instead of the upstream API.
Every request is scanned before it leaves, and every response is scanned before
it comes back::

    promptshield serve --upstream https://api.openai.com --config promptshield.yaml
    export OPENAI_BASE_URL=http://localhost:8080/v1

Requires the ``proxy`` extra: ``pip install "promptshield[proxy]"``.
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

try:
    import httpx
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse
except ImportError as exc:  # pragma: no cover
    raise ImportError("Install the proxy extra: pip install 'promptshield[proxy]'") from exc

from .models import ScanResult
from .shield import Shield

_HOP_HEADERS = {"authorization", "openai-organization", "openai-project", "x-api-key", "anthropic-version"}


def _content_text(content: Any) -> str:
    """Flatten OpenAI message content (string or list of parts) into text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def _blocked(result: ScanResult, status: int = 400, message: Optional[str] = None) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "type": "promptshield_blocked",
                "code": f"{result.direction}_blocked",
                "message": message or f"Request blocked by PromptShield ({result.direction}).",
                "promptshield": result.to_dict(),
            }
        },
    )


def create_app(shield: Optional[Shield] = None, upstream: Optional[str] = None,
               transport: Optional[httpx.AsyncBaseTransport] = None) -> FastAPI:
    shield = shield or Shield()
    upstream = (upstream or os.environ.get("PROMPTSHIELD_UPSTREAM", "https://api.openai.com")).rstrip("/")
    client = httpx.AsyncClient(base_url=upstream, timeout=120, transport=transport)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await client.aclose()

    app = FastAPI(title="PromptShield proxy", version="0.1.0", lifespan=lifespan)

    @app.get("/health")
    async def health() -> Dict[str, str]:
        return {"status": "ok", "upstream": upstream}

    @app.post("/v1/scan")
    async def scan(payload: Dict[str, Any]) -> Dict[str, Any]:
        """Scan arbitrary text without calling a model.

        Body: ``{"text": "...", "direction": "input|output|document"}``
        """
        text = payload.get("text", "")
        direction = payload.get("direction", "input")
        fn = {"input": shield.scan_input, "output": shield.scan_output, "document": shield.scan_document}.get(direction)
        if fn is None:
            return JSONResponse(status_code=422, content={"error": "direction must be input|output|document"})
        return fn(text).to_dict()

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        body = await request.json()
        if body.get("stream"):
            return JSONResponse(status_code=400, content={"error": {
                "type": "promptshield_unsupported",
                "message": "Streaming is not supported by the PromptShield proxy; output must be scanned as a whole."}})

        messages: List[Dict[str, Any]] = body.get("messages", [])
        for msg in messages:
            role = msg.get("role")
            text = _content_text(msg.get("content"))
            if not text:
                continue
            if role == "user":
                res = shield.scan_input(text)
            elif role == "tool":
                # Tool results are untrusted third-party data: indirect injection vector.
                res = shield.scan_document(text)
            else:
                continue
            if res.blocked:
                return _blocked(res)
            if res.sanitized_text is not None and res.sanitized_text != text:
                msg["content"] = res.sanitized_text

        headers = {k: v for k, v in request.headers.items() if k.lower() in _HOP_HEADERS}
        upstream_resp = await client.post("/v1/chat/completions", json=body, headers=headers)
        if upstream_resp.status_code >= 400:
            return JSONResponse(status_code=upstream_resp.status_code, content=_safe_json(upstream_resp))

        data = upstream_resp.json()
        for choice in data.get("choices", []):
            message = choice.get("message") or {}
            text = _content_text(message.get("content"))
            if text:
                res = shield.scan_output(text)
                if res.blocked:
                    return _blocked(res, status=502, message="Model response blocked by PromptShield.")
                if res.sanitized_text is not None:
                    message["content"] = res.sanitized_text
            if shield.policy is not None:
                for call in message.get("tool_calls") or []:
                    fn = call.get("function", {})
                    try:
                        args = json.loads(fn.get("arguments") or "{}")
                    except json.JSONDecodeError:
                        args = {"_raw": fn.get("arguments")}
                    decision = shield.check_tool_call(fn.get("name", ""), args)
                    if not decision.allowed:
                        return JSONResponse(status_code=403, content={"error": {
                            "type": "promptshield_tool_denied",
                            "message": f"Tool call '{decision.tool}' denied by policy.",
                            "promptshield": decision.to_dict()}})
        return data

    return app


def _safe_json(resp: "httpx.Response") -> Any:
    try:
        return resp.json()
    except ValueError:
        return {"error": {"message": resp.text[:500]}}
