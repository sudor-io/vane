#!/usr/bin/env python3
"""Score a Vane JSON report against an expected-findings matrix.

Usage:
    python3 bench/score.py bench/expected/dvwa.toml /tmp/dvwa.json [--markdown]

Matching: a finding satisfies an expectation when its issue definition id is
equal and the expectation's `url` regex matches the finding URL. Required
(`must`, not `optional`) expectations drive recall; `forbid` expectations are
known false-positive traps. Exit code 1 when a required expectation is
missed or a forbidden finding is present, so the script can gate CI.
"""
import json
import re
import sys
import tomllib


def matches(exp, finding):
    if "id" in exp and finding.get("id") != exp["id"]:
        return False
    return re.search(exp.get("url", "."), finding.get("url", "")) is not None


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    with open(argv[1], "rb") as f:
        expected = tomllib.load(f)
    with open(argv[2], encoding="utf-8") as f:
        report = json.load(f)
    findings = report.get("findings", [])
    markdown = "--markdown" in argv

    rows = []
    required = hit_required = 0
    for exp in expected.get("must", []):
        hit = any(matches(exp, f) for f in findings)
        optional = exp.get("optional", False)
        if not optional:
            required += 1
            hit_required += hit
        rows.append(("found" if hit else ("missed" if not optional else "optional-missed"), exp["name"]))
    forbidden = []
    for exp in expected.get("forbid", []):
        bad = [f for f in findings if matches(exp, f)]
        if bad:
            forbidden.append((exp["name"], len(bad)))

    expected_ids = {e.get("id") for e in expected.get("must", [])}
    unexpected = sorted(
        {(f["id"], f["name"]) for f in findings if f.get("id") not in expected_ids}
    )
    recall = hit_required / required if required else 1.0

    if markdown:
        print(f"### {expected.get('target', argv[1])}\n")
        print(f"Recall (required): **{hit_required}/{required} ({recall:.0%})** · findings: {len(findings)} · forbidden hits: {len(forbidden)}\n")
        print("| Result | Expectation |\n|---|---|")
        for status, name in rows:
            print(f"| {status} | {name} |")
        if forbidden:
            print("\n**False-positive traps triggered:** " + ", ".join(f"{n} ({c})" for n, c in forbidden))
        if unexpected:
            print("\nOther issue types reported (review for false positives): " + ", ".join(f"{n} [{i}]" for i, n in unexpected))
    else:
        for status, name in rows:
            print(f"{status:16} {name}")
        for name, count in forbidden:
            print(f"{'FORBIDDEN':16} {name} ({count})")
        print(f"recall {hit_required}/{required} = {recall:.0%}; {len(findings)} findings; {len(unexpected)} other issue types")

    return 1 if hit_required < required or forbidden else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
