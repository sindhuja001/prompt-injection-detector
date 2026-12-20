"""Command-line interface: python -m injection_detector.cli "text" | -f file | stdin"""
from __future__ import annotations

import argparse
import json
import sys

from .detector import InjectionDetector


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="injection-detector", description="Detect adversarial prompts.")
    p.add_argument("text", nargs="?", help="Text to analyze (omit to read stdin)")
    p.add_argument("-f", "--file", help="Read text from a file")
    p.add_argument("-t", "--threshold", type=float, default=0.65, help="Block threshold 0-1 (default 0.65)")
    p.add_argument("--json", action="store_true", help="Output JSON")
    args = p.parse_args(argv)

    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            text = fh.read()
    elif args.text is not None:
        text = args.text
    else:
        text = sys.stdin.read()

    res = InjectionDetector(block_threshold=args.threshold).analyze(text)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        verdict = "BLOCKED" if res.blocked else "ALLOWED"
        print(f"{verdict}  level={res.threat_level}  score={res.risk_score}")
        if res.categories:
            print("categories:", ", ".join(res.categories))
        if res.obfuscation_flags:
            print("obfuscation:", ", ".join(res.obfuscation_flags))
        for f in res.findings:
            print(f"  [{f['rule_id']}] {f['description']}  -> {f['matched_text']!r}")
    return 1 if res.blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
