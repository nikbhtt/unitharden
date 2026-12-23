"""unitharden: score systemd service units for sandboxing, offline, with drop-in fixes."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import check_unit, dropin, exposure, rating
from .units import find_units


def _key(setting: str) -> str:
    return setting.split("=")[0].split(" ")[0]


def audit(units):
    out = []
    for u in units:
        if not u.sections.get("Service"):
            continue
        res = check_unit(u)
        weakened = []
        for x in res:
            origin = u.origin.get(("Service", _key(x.setting)), "")
            if not x.ok and any(origin.startswith(d.name + ":") for d in u.dropins):
                weakened.append(f"{x.setting} ({origin})")
        out.append({"unit": u.name, "path": str(u.path), "exposure": exposure(res),
                    "rating": rating(exposure(res)), "dropins": [str(d) for d in u.dropins],
                    "weakened_by_dropin": weakened, "results": res, "_unit": u})
    return sorted(out, key=lambda r: -r["exposure"])


def to_markdown(rows) -> str:
    lines = ["# systemd sandboxing report", "",
             "Exposure runs from 0 (locked down) to 10 (no sandboxing), with its own weights, in the spirit of "
             "`systemd-analyze security`.", "",
             "| Unit | Exposure | Rating | Missing (highest weight first) |", "|---|---:|---|---|"]
    for r in rows:
        miss = sorted((x for x in r["results"] if not x.ok), key=lambda x: -x.weight * (1 - x.credit))
        lines.append(f"| {r['unit']} | {r['exposure']} | {r['rating']} | "
                     f"{', '.join(_key(x.setting) for x in miss[:6]) or '-'}{' ...' if len(miss) > 6 else ''} |")
    for r in rows:
        bad = [x for x in r["results"] if not x.ok]
        if not bad:
            continue
        lines += ["", f"## {r['unit']}: {r['exposure']} {r['rating']}", ""]
        if r["weakened_by_dropin"]:
            lines += [f"**Weakened by a drop-in:** {', '.join(r['weakened_by_dropin'])}", ""]
        lines += ["| ID | Setting | Weight | Now | Fix |", "|---|---|---:|---|---|"]
        for x in sorted(bad, key=lambda x: -x.weight):
            fix = x.fix.replace("\n", "<br>")
            lines.append(f"| {x.id} | {x.setting} | {x.weight} | {x.current} | `{fix}` |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="unitharden", description=__doc__)
    ap.add_argument("paths", nargs="+", help=".service files or directories of them (e.g. /etc/systemd/system)")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--write-dropins", metavar="DIR",
                    help="write DIR/<unit>.d/50-hardening.conf for every unit with missing settings")
    ap.add_argument("--fail-above", type=float, default=5.0, help="exit 1 if any unit's exposure is above this")
    a = ap.parse_args(argv)
    try:
        rows = audit(find_units(a.paths))
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not rows:
        print("error: no service units found", file=sys.stderr)
        return 2
    md = to_markdown(rows)
    if a.write_dropins:
        for r in rows:
            if any(not x.ok for x in r["results"]):
                d = Path(a.write_dropins) / f"{r['unit']}.d"
                d.mkdir(parents=True, exist_ok=True)
                (d / "50-hardening.conf").write_text(dropin(r["_unit"], r["results"]), encoding="utf-8")
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    if a.json:
        Path(a.json).write_text(json.dumps([{k: ([x.to_dict() for x in v] if k == "results" else v)
                                             for k, v in r.items() if k != "_unit"} for r in rows],
                                           indent=2) + "\n", encoding="utf-8")
    if not a.md and not a.json:
        print(md)
    return 1 if any(r["exposure"] > a.fail_above for r in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
