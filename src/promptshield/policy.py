"""Tool-call guard for LLM agents.

Agents that can call tools turn a successful prompt injection into real-world
impact (deleting files, sending email, moving money). The policy engine enforces
least privilege on every tool call *before* it executes:

* allow / deny lists per tool, with a default-deny posture
* per-argument constraints (regex, length, allowed values, path prefixes, ranges)
* deny-patterns on arguments (e.g. destructive SQL)
* sliding-window rate limits
* optional injection scanning of string arguments
"""

from __future__ import annotations

import posixpath
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional

from .models import ToolCallDecision


@dataclass
class ArgRule:
    type: Optional[str] = None  # str | int | float | bool | list | dict
    required: bool = False
    pattern: Optional[str] = None  # must fully match
    deny_patterns: List[str] = field(default_factory=list)
    allowed_values: Optional[List[Any]] = None
    allowed_prefixes: Optional[List[str]] = None  # for filesystem paths / URLs
    max_length: Optional[int] = None
    min: Optional[float] = None
    max: Optional[float] = None

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ArgRule":
        return cls(**{k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__})


_TYPES = {"str": str, "int": int, "float": (int, float), "bool": bool, "list": list, "dict": dict}


@dataclass
class ToolRule:
    allow: bool = True
    args: Dict[str, ArgRule] = field(default_factory=dict)
    strict_args: bool = False  # reject arguments not declared in `args`
    rate_limit: Optional[Dict[str, float]] = None  # {max_calls, per_seconds}
    require_confirmation: bool = False

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ToolRule":
        d = d or {}
        return cls(
            allow=d.get("allow", True),
            args={k: ArgRule.from_dict(v) for k, v in (d.get("args") or {}).items()},
            strict_args=d.get("strict_args", False),
            rate_limit=d.get("rate_limit"),
            require_confirmation=d.get("require_confirmation", False),
        )


class ToolPolicy:
    def __init__(self, tools: Optional[Dict[str, ToolRule]] = None, default: str = "deny",
                 scan_arguments: bool = True, arg_scanner: Optional[Callable[[str], float]] = None,
                 arg_risk_threshold: float = 0.7):
        if default not in ("allow", "deny"):
            raise ValueError("default must be 'allow' or 'deny'")
        self.tools = tools or {}
        self.default = default
        self.scan_arguments = scan_arguments
        self.arg_scanner = arg_scanner
        self.arg_risk_threshold = arg_risk_threshold
        self._calls: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    @classmethod
    def from_dict(cls, d: Dict[str, Any], **kwargs) -> "ToolPolicy":
        d = d or {}
        return cls(
            tools={name: ToolRule.from_dict(rule) for name, rule in (d.get("tools") or {}).items()},
            default=d.get("default", "deny"),
            scan_arguments=d.get("scan_arguments", True),
            arg_risk_threshold=d.get("arg_risk_threshold", 0.7),
            **kwargs,
        )

    # ------------------------------------------------------------------ checks
    def check(self, tool: str, args: Optional[Dict[str, Any]] = None, confirmed: bool = False) -> ToolCallDecision:
        args = args or {}
        rule = self.tools.get(tool)
        if rule is None:
            if self.default == "deny":
                return ToolCallDecision(False, tool, [f"tool '{tool}' is not in the allowlist (default deny)"])
            rule = ToolRule()
        if not rule.allow:
            return ToolCallDecision(False, tool, [f"tool '{tool}' is explicitly denied"])

        reasons: List[str] = []
        if rule.strict_args:
            unknown = set(args) - set(rule.args)
            if unknown:
                reasons.append(f"undeclared arguments: {sorted(unknown)}")

        for name, ar in rule.args.items():
            if name not in args:
                if ar.required:
                    reasons.append(f"missing required argument '{name}'")
                continue
            reasons.extend(self._check_arg(name, args[name], ar))

        if self.scan_arguments and self.arg_scanner:
            for name, value in _iter_strings(args):
                risk = self.arg_scanner(value)
                if risk >= self.arg_risk_threshold:
                    reasons.append(f"argument '{name}' looks like a prompt injection (risk {risk:.2f})")

        if rule.require_confirmation and not confirmed:
            reasons.append(f"tool '{tool}' requires human confirmation")

        if not reasons and rule.rate_limit and not self._rate_ok(tool, rule.rate_limit):
            reasons.append(
                f"rate limit exceeded ({int(rule.rate_limit['max_calls'])} calls / {rule.rate_limit['per_seconds']}s)")

        return ToolCallDecision(not reasons, tool, reasons)

    def _check_arg(self, name: str, value: Any, ar: ArgRule) -> List[str]:
        r: List[str] = []
        if ar.type:
            expected = _TYPES.get(ar.type)
            if expected and (not isinstance(value, expected) or (ar.type in ("int", "float") and isinstance(value, bool))):
                return [f"argument '{name}' must be of type {ar.type}"]
        if ar.allowed_values is not None and value not in ar.allowed_values:
            r.append(f"argument '{name}' value {value!r} not in allowed values")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if ar.min is not None and value < ar.min:
                r.append(f"argument '{name}' below minimum {ar.min}")
            if ar.max is not None and value > ar.max:
                r.append(f"argument '{name}' above maximum {ar.max}")
        if isinstance(value, str):
            if ar.max_length is not None and len(value) > ar.max_length:
                r.append(f"argument '{name}' exceeds max length {ar.max_length}")
            if ar.pattern and not re.fullmatch(ar.pattern, value):
                r.append(f"argument '{name}' does not match required pattern")
            for dp in ar.deny_patterns:
                if re.search(dp, value):
                    r.append(f"argument '{name}' matches denied pattern {dp!r}")
            if ar.allowed_prefixes is not None:
                candidate = value
                if value.startswith("/") or ".." in value:
                    candidate = posixpath.normpath(value)
                    if value.endswith("/") and not candidate.endswith("/"):
                        candidate += "/"
                if not any(candidate.startswith(p) for p in ar.allowed_prefixes):
                    r.append(f"argument '{name}' is outside allowed prefixes")
        return r

    def _rate_ok(self, tool: str, rl: Dict[str, float]) -> bool:
        now = time.monotonic()
        window = float(rl.get("per_seconds", 60))
        limit = int(rl.get("max_calls", 10))
        with self._lock:
            q = self._calls[tool]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


def _iter_strings(obj: Any, prefix: str = ""):
    if isinstance(obj, str):
        yield prefix or "value", obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, f"{prefix}[{i}]")
