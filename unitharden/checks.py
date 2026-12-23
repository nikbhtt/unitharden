"""Sandboxing checks and an exposure score from 0 (locked down) to 10 (no sandbox)."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .units import Unit

TRUE = {"yes", "true", "on", "1"}
DANGEROUS_CAPS = {"CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_DAC_OVERRIDE",
                  "CAP_DAC_READ_SEARCH", "CAP_SETUID", "CAP_SETGID", "CAP_SYS_RAWIO", "CAP_NET_ADMIN",
                  "CAP_SYS_BOOT", "CAP_BPF", "CAP_SYS_CHROOT", "CAP_FOWNER", "CAP_CHOWN", "CAP_MKNOD",
                  "CAP_LINUX_IMMUTABLE", "CAP_SYS_TIME", "CAP_AUDIT_CONTROL", "CAP_MAC_ADMIN",
                  "CAP_MAC_OVERRIDE", "CAP_SETPCAP", "CAP_KILL", "CAP_IPC_OWNER", "CAP_SYSLOG"}
ROOT = {"root", "0"}


@dataclass
class Result:
    id: str
    setting: str
    ok: bool
    weight: int
    current: str
    fix: str          # drop-in line(s) that fix it
    note: str = ""    # what the fix can break
    credit: float = 0.0  # share of the weight earned by a partial setting

    def to_dict(self):
        return asdict(self)


def _bool(u: Unit, key: str) -> bool:
    return (u.get(key) or "").lower() in TRUE


def _caps(u: Unit, key: str) -> tuple[str, set[str]] | None:
    """("allow", caps) or ("deny", caps) after applying every assignment in order; None if never set."""
    state: tuple[str, set[str]] | None = None
    for v in u.values(key):
        if v == "":
            state = ("allow", set())
            continue
        invert = v.startswith("~")
        items = {c.upper() for c in v.lstrip("~").split()}
        if state is None:
            state = ("deny" if invert else "allow", items)
        elif state[0] == "allow":
            state = ("allow", state[1] - items if invert else state[1] | items)
        else:
            state = ("deny", state[1] | items if invert else state[1] - items)
    return state


def _dangerous(state, default_all: bool) -> set[str]:
    if state is None:
        return {"(all capabilities)"} if default_all else set()
    mode, caps = state
    return caps & DANGEROUS_CAPS if mode == "allow" else DANGEROUS_CAPS - caps


def check_unit(u: Unit) -> list[Result]:
    r: list[Result] = []
    user = u.get("User")
    dynamic = _bool(u, "DynamicUser")
    as_root = not dynamic and (user is None or user in ROOT)
    r.append(Result("UH01", "User= / DynamicUser=", not as_root, 10,
                    f"User={user}" if user else ("DynamicUser=yes" if dynamic else "runs as root (no User=)"),
                    "DynamicUser=yes", "or a dedicated User=; needs StateDirectory= for persistent files"))
    r.append(Result("UH02", "NoNewPrivileges", _bool(u, "NoNewPrivileges") or dynamic, 8,
                    u.get("NoNewPrivileges", default="unset"), "NoNewPrivileges=yes",
                    "breaks services that must exec setuid helpers (sudo, ping on old systems)"))
    ps = (u.get("ProtectSystem") or "no").lower()
    # yes/full already make /usr (and /etc) read-only, so they earn part of the weight.
    r.append(Result("UH03", "ProtectSystem", ps == "strict", 8, f"ProtectSystem={ps}", "ProtectSystem=strict",
                    "the whole filesystem becomes read-only: list writable paths in ReadWritePaths= or StateDirectory=",
                    credit={"yes": 0.4, "true": 0.4, "full": 0.6}.get(ps, 0.0)))
    ph = (u.get("ProtectHome") or "no").lower()
    r.append(Result("UH04", "ProtectHome", ph in TRUE | {"read-only", "tmpfs"} or dynamic, 6,
                    f"ProtectHome={ph}", "ProtectHome=yes"))
    r.append(Result("UH05", "PrivateTmp", _bool(u, "PrivateTmp") or dynamic, 5,
                    u.get("PrivateTmp", default="unset"), "PrivateTmp=yes",
                    "files in /tmp are no longer shared with other services"))
    r.append(Result("UH06", "PrivateDevices", _bool(u, "PrivateDevices"), 5,
                    u.get("PrivateDevices", default="unset"), "PrivateDevices=yes", "breaks access to hardware devices"))
    for i, key in enumerate(["ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
                             "ProtectControlGroups", "ProtectClock", "ProtectHostname"]):
        r.append(Result(f"UH{7 + i:02d}", key, _bool(u, key), 4 if i < 3 else 2,
                        u.get(key, default="unset"), f"{key}=yes"))
    r.append(Result("UH13", "RestrictSUIDSGID", _bool(u, "RestrictSUIDSGID") or dynamic, 4,
                    u.get("RestrictSUIDSGID", default="unset"), "RestrictSUIDSGID=yes"))
    bad = _dangerous(_caps(u, "CapabilityBoundingSet"), True)
    r.append(Result("UH14", "CapabilityBoundingSet", not bad, 9,
                    ", ".join(sorted(bad)) if bad else "no dangerous capabilities",
                    "CapabilityBoundingSet=" + ("\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE" if "CAP_NET_BIND_SERVICE" in
                                                 (_caps(u, "AmbientCapabilities") or ("", set()))[1] else ""),
                    "an empty set drops every capability; add back only what the service needs"))
    amb = _dangerous(_caps(u, "AmbientCapabilities"), False)
    r.append(Result("UH15", "AmbientCapabilities", not amb, 8,
                    ", ".join(sorted(amb)) if amb else "none dangerous", "AmbientCapabilities=",
                    "grant only narrow capabilities such as CAP_NET_BIND_SERVICE"))
    fams = u.words("RestrictAddressFamilies")
    r.append(Result("UH16", "RestrictAddressFamilies", bool(fams) and not fams[0].startswith("~"), 5,
                    " ".join(fams) or "unset", "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                    "add AF_NETLINK if the service enumerates interfaces"))
    ns = (u.get("RestrictNamespaces") or "no").lower()
    r.append(Result("UH17", "RestrictNamespaces", ns in TRUE, 4, f"RestrictNamespaces={ns}",
                    "RestrictNamespaces=yes", "breaks services that create containers"))
    for key, w, note in [("LockPersonality", 2, ""), ("RestrictRealtime", 2, ""),
                         ("MemoryDenyWriteExecute", 3, "breaks JIT runtimes (Node.js, Java, PyPy, LuaJIT)")]:
        r.append(Result(f"UH{18 + ['LockPersonality', 'RestrictRealtime', 'MemoryDenyWriteExecute'].index(key)}",
                        key, _bool(u, key), w, u.get(key, default="unset"), f"{key}=yes", note))
    scf = u.words("SystemCallFilter")
    r.append(Result("UH21", "SystemCallFilter", bool(scf) and not scf[0].startswith("~") or
                    any(w in ("~@privileged", "~@mount", "~@module") for w in scf) and len(scf) >= 3, 6,
                    " ".join(scf) or "unset",
                    "SystemCallFilter=\nSystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\n"
                    "SystemCallErrorNumber=EPERM", "test first: a missing syscall kills the service"))
    r.append(Result("UH22", "SystemCallArchitectures", u.get("SystemCallArchitectures") == "native", 2,
                    u.get("SystemCallArchitectures", default="unset"), "SystemCallArchitectures=native"))
    return r


def exposure(results: list[Result]) -> float:
    total = sum(x.weight for x in results)
    bad = sum(x.weight * (1 - x.credit) for x in results if not x.ok)
    return round(10 * bad / total, 1) if total else 0.0


def rating(score: float) -> str:
    return "OK" if score < 2.5 else "MEDIUM" if score < 5 else "EXPOSED" if score < 7.5 else "UNSAFE"


def dropin(unit: Unit, results: list[Result]) -> str:
    lines = [f"# Hardening drop-in for {unit.name} generated by unitharden.",
             "# Review each line, then: systemctl daemon-reload && systemctl restart " + unit.name,
             "# Check the result with: systemd-analyze security " + unit.name, "", "[Service]"]
    for x in results:
        if x.ok:
            continue
        if x.note:
            lines.append(f"# {x.setting}: {x.note}")
        lines.extend(x.fix.splitlines())
    return "\n".join(lines) + "\n"
