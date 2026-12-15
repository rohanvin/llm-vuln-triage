"""Turn raw Semgrep JSON into clean finding records for the triage agent.

Each record gets a stable id, the rule metadata, and a numbered code window
around the match. Juice Shop marks its intended bugs with
`vuln-code-snippet` comments; those are stripped from the code window so the
model can't read the answer key.

Usage: python triage/prepare.py --semgrep data/semgrep.json --repo ../juice-shop
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

MARKER = re.compile(r"\s*(//|#|/\*)\s*vuln-code-snippet.*$")
CONTEXT = 15          # lines above/below the match
MAX_LINE = 300        # truncate minified lines


def strip_markers(line: str) -> str | None:
    """Remove answer-key comments. Returns None if the whole line was a marker."""
    cleaned = MARKER.sub("", line)
    if cleaned.strip() == "" and line.strip() != "":
        return None
    return cleaned


def code_window(path: Path, start: int, end: int) -> str:
    lines = path.read_text(errors="ignore").split("\n")
    lo, hi = max(1, start - CONTEXT), min(len(lines), end + CONTEXT)
    out = []
    for n in range(lo, hi + 1):
        text = strip_markers(lines[n - 1])
        if text is None:
            continue
        mark = ">>" if start <= n <= end else "  "
        out.append(f"{mark}{n:5d} | {text[:MAX_LINE]}")
    return "\n".join(out)


def rule_id(check_id: str) -> str:
    """Semgrep prefixes local rule ids with the rules folder path; keep only the registry-style id."""
    return check_id.split("semgrep-rules.", 1)[-1]


def finding_id(r: dict) -> str:
    key = f"{rule_id(r['check_id'])}|{r['path']}|{r['start']['line']}|{r['start']['col']}"
    return hashlib.sha1(key.encode()).hexdigest()[:10]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--semgrep", default="data/semgrep.json")
    ap.add_argument("--repo", default="../juice-shop")
    ap.add_argument("--out", default="data/findings.jsonl")
    args = ap.parse_args()

    repo = Path(args.repo)
    results = json.loads(Path(args.semgrep).read_text())["results"]
    seen = set()
    with open(args.out, "w") as f:
        for r in results:
            fid = finding_id(r)
            if fid in seen:  # Semgrep sometimes reports the same match more than once
                continue
            seen.add(fid)
            meta = r["extra"].get("metadata", {})
            rec = {
                "id": fid,
                "rule": r["check_id"].split(".")[-1],
                "rule_id": rule_id(r["check_id"]),
                "category": meta.get("category"),
                "cwe": meta.get("cwe"),
                "message": r["extra"]["message"].strip(),
                "path": r["path"],
                "line": r["start"]["line"],
                "end_line": r["end"]["line"],
                "code": code_window(repo / r["path"], r["start"]["line"], r["end"]["line"]),
            }
            f.write(json.dumps(rec) + "\n")
    print(f"wrote {len(seen)} findings to {args.out} ({len(results) - len(seen)} duplicates dropped)")


if __name__ == "__main__":
    main()
