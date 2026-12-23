"""Read systemd unit files and their drop-ins the way systemd merges them.

* ``#`` and ``;`` start comments; a trailing backslash continues the line.
* Keys can repeat. For list settings an empty assignment (``Key=``) clears what came before.
* Drop-ins in ``<unit>.d/*.conf`` are applied after the main file, in file-name order.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Unit:
    name: str
    path: Path
    sections: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    dropins: list[Path] = field(default_factory=list)
    origin: dict[tuple[str, str], str] = field(default_factory=dict)  # (section, key) -> "file:line"

    def values(self, key: str, section: str = "Service") -> list[str]:
        return self.sections.get(section, {}).get(key, [])

    def get(self, key: str, section: str = "Service", default: str | None = None) -> str | None:
        v = self.values(key, section)
        return v[-1] if v else default

    def words(self, key: str, section: str = "Service") -> list[str]:
        vals = self.values(key, section)
        if "" in vals:
            vals = vals[len(vals) - vals[::-1].index(""):]
        return [w for v in vals for w in v.split()]


def _logical_lines(text: str):
    buf, start = "", None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buf and (not line or line[0] in "#;"):
            continue
        if start is None:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        yield start, buf + line
        buf, start = "", None
    if buf:
        yield start, buf


def apply(unit: Unit, path: Path) -> None:
    section = None
    for n, line in _logical_lines(path.read_text(encoding="utf-8", errors="replace")):
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            unit.sections.setdefault(section, {})
            continue
        if section is None or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        bucket = unit.sections[section]
        if value == "":
            bucket[key] = [""]  # reset; kept as "" because for some keys (CapabilityBoundingSet=) empty means "none"
        else:
            bucket.setdefault(key, []).append(value)
        unit.origin[(section, key)] = f"{path.name}:{n}"


def load_unit(path: str | Path) -> Unit:
    path = Path(path)
    unit = Unit(path.name, path)
    apply(unit, path)
    d = path.with_name(path.name + ".d")
    if d.is_dir():
        for conf in sorted(d.glob("*.conf")):
            apply(unit, conf)
            unit.dropins.append(conf)
    return unit


def find_units(paths) -> list[Unit]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(x for x in p.glob("*.service") if x.is_file())
        else:
            files.append(p)
    return [load_unit(f) for f in files]
