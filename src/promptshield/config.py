"""Shield configuration, loadable from YAML or a dict."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


@dataclass
class ShieldConfig:
    # Risk score (0..1) at or above which a message is blocked.
    block_threshold: float = 0.7
    # Retrieved documents / tool results should not contain instructions at all,
    # so indirect content is held to a stricter bar.
    document_block_threshold: float = 0.5

    detect_injection: bool = True
    detect_encoded: bool = True
    detect_secrets: bool = True
    include_pii: bool = True

    # What to do when secrets/PII are found: "redact", "block" or "allow" (report only).
    input_secrets_action: str = "redact"
    output_secrets_action: str = "redact"

    # Weight applied to the optional ML classifier's score.
    classifier_threshold: float = 0.8

    secret_allowlist: List[str] = field(default_factory=list)
    custom_rules: List[Dict[str, Any]] = field(default_factory=list)
    tool_policy: Optional[Dict[str, Any]] = None

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "ShieldConfig":
        d = dict(d or {})
        unknown = set(d) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"Unknown config keys: {sorted(unknown)}")
        cfg = cls(**d)
        for key in ("input_secrets_action", "output_secrets_action"):
            if getattr(cfg, key) not in ("redact", "block", "allow"):
                raise ValueError(f"{key} must be one of redact|block|allow")
        return cfg

    @classmethod
    def from_yaml(cls, path: Union[str, Path]) -> "ShieldConfig":
        import yaml

        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})
