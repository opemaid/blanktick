"""Export the guard's security log for a SIEM (Splunk, Sentinel, Elastic, Wazuh ...).

    python -m blanktick_guard.export --format cef  --out guard.cef
    python -m blanktick_guard.export --format jsonl --out guard.jsonl --since 2026-12-01

It writes a FILE. Shipping it to the SIEM is the SIEM agent's job (most already watch
a folder): the guard and Blanktick never open a network connection, and an export
that did would break the one promise everything else rests on.

The chain check runs first; a broken chain is written into the export as its own
event, so the SIEM sees that the log was edited rather than silently trusting it.
"""
import argparse
import json
import sys
from pathlib import Path

from .guard import GUARD_VERSION, guard_dir, verify_log

_SEVERITY = {"blocked": 7, "would-block": 5, "flagged": 3, "masked": 4, "review": 3, "approved": 2,
             "error-allowed": 6, "log-tampered": 9}


def _cef_escape(v, header=False) -> str:
    s = str(v)
    if header:
        return s.replace("\\", "\\\\").replace("|", "\\|")
    return s.replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def to_cef(e: dict) -> str:
    outcome = e.get("outcome", "event")
    name = f"AI Guard {outcome} {e.get('kind', '')}".strip()
    ext = {
        "rt": e.get("time", ""), "cs1Label": "bot", "cs1": e.get("bot", ""),
        "cs2Label": "reasons", "cs2": ",".join(e.get("reasons") or []),
        "cs3Label": "action", "cs3": e.get("action", ""), "cs4Label": "source", "cs4": e.get("source", ""),
        "suser": e.get("user", ""), "cn1Label": "score", "cn1": e.get("score", 0),
        "act": outcome, "msg": f"mode={e.get('mode', '')} length={e.get('length', 0)}",
    }
    # Drop empty values, and a custom-string label whose value is empty (cs3Label with no cs3).
    keep = {k: v for k, v in ext.items() if v not in ("", None)}
    keep = {k: v for k, v in keep.items() if not (k.endswith("Label") and k[:-5] not in keep)}
    body = " ".join(f"{k}={_cef_escape(v)}" for k, v in keep.items())
    return (f"CEF:0|Blanktick|AI Guard|{_cef_escape(GUARD_VERSION, True)}|{_cef_escape(outcome, True)}|"
            f"{_cef_escape(name, True)}|{_SEVERITY.get(outcome, 3)}|{body}")


def export(fmt: str, out: Path, *, directory=None, since: str = "") -> int:
    src = Path(directory or guard_dir()) / "events.jsonl"
    events = []
    if src.is_file():
        for line in src.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if since and str(e.get("time", "")) < since:
                continue
            events.append(e)
        _, broken = verify_log(src)
        if broken:
            events.append({"time": events[-1]["time"] if events else "", "bot": "*", "outcome": "log-tampered",
                           "kind": "integrity", "reasons": [f"chain-broken-at-line:{broken}"], "score": 0})
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write((to_cef(e) if fmt == "cef" else json.dumps(e, separators=(",", ":"))) + "\n")
    return len(events)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export the AI Guard security log to a file for a SIEM.")
    ap.add_argument("--format", choices=("cef", "jsonl"), default="jsonl")
    ap.add_argument("--out", required=True)
    ap.add_argument("--since", default="", help="only events at or after this ISO time, e.g. 2026-12-01")
    ap.add_argument("--dir", help="guard folder (default: the shared Blanktick folder)")
    a = ap.parse_args(argv)
    n = export(a.format, Path(a.out), directory=a.dir, since=a.since)
    print(f"wrote {n} events to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
