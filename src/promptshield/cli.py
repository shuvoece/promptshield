"""Command-line interface: ``promptshield scan|scan-output|check-tool|bench|serve``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .shield import Shield

_COLORS = {"allow": "\033[32m", "redact": "\033[33m", "block": "\033[31m"}
_RESET = "\033[0m"


def _shield(args) -> Shield:
    kwargs = {}
    if getattr(args, "system_prompt", None):
        kwargs["system_prompt"] = args.system_prompt
    if args.config:
        return Shield.from_yaml(args.config, **kwargs)
    return Shield(**kwargs)


def _read_text(args) -> str:
    if args.text is not None:
        return args.text
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            return fh.read()
    return sys.stdin.read()


def _print_result(result, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return
    color = _COLORS.get(result.action.value, "") if sys.stdout.isatty() else ""
    reset = _RESET if color else ""
    print(f"{color}{result.action.value.upper()}{reset}  risk={result.risk_score:.2f}  direction={result.direction}")
    for f in result.findings:
        print(f"  - [{f.severity.value:<8}] {f.rule:<32} {f.message}" + (f"  ({f.match!r})" if f.match else ""))
    if result.action.value == "redact":
        print("\nSanitized:\n" + (result.sanitized_text or ""))


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="promptshield", description="Prompt-injection firewall for LLM apps")
    p.add_argument("--version", action="version", version=f"promptshield {__version__}")
    p.add_argument("-c", "--config", help="YAML config file")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, help_ in (("scan", "scan a prompt (input)"), ("scan-doc", "scan untrusted retrieved content"),
                        ("scan-output", "scan a model response")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("text", nargs="?", help="text to scan (default: stdin)")
        s.add_argument("-f", "--file", help="read text from file")
        s.add_argument("--json", action="store_true", help="JSON output")
        if name == "scan-output":
            s.add_argument("--system-prompt", help="system prompt to check for leakage")

    t = sub.add_parser("check-tool", help="check a tool call against the policy in --config")
    t.add_argument("tool")
    t.add_argument("arguments", nargs="?", default="{}", help="JSON object of arguments")
    t.add_argument("--confirmed", action="store_true")

    b = sub.add_parser("bench", help="run the benchmark")
    b.add_argument("--dataset", help="JSONL dataset (default: bundled)")
    b.add_argument("--show-errors", action="store_true")

    sv = sub.add_parser("serve", help="run the OpenAI-compatible firewall proxy")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--upstream", default=None, help="upstream API base URL (default https://api.openai.com)")

    args = p.parse_args(argv)

    if args.cmd in ("scan", "scan-doc", "scan-output"):
        shield = _shield(args)
        text = _read_text(args)
        fn = {"scan": shield.scan_input, "scan-doc": shield.scan_document, "scan-output": shield.scan_output}[args.cmd]
        result = fn(text)
        _print_result(result, args.json)
        return 2 if result.blocked else 0

    if args.cmd == "check-tool":
        shield = _shield(args)
        decision = shield.check_tool_call(args.tool, json.loads(args.arguments), confirmed=args.confirmed)
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 2

    if args.cmd == "bench":
        from .bench import load_dataset, run_benchmark

        shield = Shield.from_yaml(args.config) if args.config else None
        rep = run_benchmark(shield, load_dataset(args.dataset))
        print(rep.summary())
        if args.show_errors:
            print("\nMissed attacks:")
            for m in rep.misses:
                print(f"  - {m['text'][:100]!r} (risk {m['risk']})")
            print("\nFalse alarms:")
            for fa in rep.false_alarms:
                print(f"  - {fa['text'][:100]!r} {fa['rules']}")
        return 0

    if args.cmd == "serve":
        try:
            import uvicorn
        except ImportError:
            print("Install the proxy extra: pip install 'promptshield[proxy]'", file=sys.stderr)
            return 1
        from .proxy import create_app

        uvicorn.run(create_app(_shield(args), upstream=args.upstream), host=args.host, port=args.port)
        return 0
    return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
