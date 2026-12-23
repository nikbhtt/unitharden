# unitharden

[![CI](https://github.com/nikbhtt/unitharden/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/unitharden/actions/workflows/ci.yml)

**Score systemd services for sandboxing without logging in to the host, then get the drop-in that fixes them.**

`systemd-analyze security` only works on a running machine, against loaded units. unitharden reads unit files and their drop-ins offline: from a repo, a config-management checkout, a container image or a collected copy of `/etc/systemd/system`. It gives each service an exposure score from 0 to 10 and writes a reviewable `50-hardening.conf` for each one.

## What it checks

22 settings, each weighted by how much it limits a compromised service:

| ID | Setting | Weight |
|---|---|---:|
| UH01 | Runs as root (no `User=` or `DynamicUser=`) | 10 |
| UH14 | `CapabilityBoundingSet` keeps dangerous capabilities (`CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_SETUID`, ...) or is unset | 9 |
| UH02, UH15 | `NoNewPrivileges`; dangerous `AmbientCapabilities` | 8 |
| UH03 | `ProtectSystem=strict` (`full` and `yes` earn partial credit) | 8 |
| UH04, UH21 | `ProtectHome`; `SystemCallFilter` allow-list | 6 |
| UH05, UH06, UH16 | `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies` | 5 |
| UH07-09, UH13, UH17 | `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `RestrictSUIDSGID`, `RestrictNamespaces` | 4 |
| UH20 | `MemoryDenyWriteExecute` | 3 |
| UH10-12, UH18, UH19, UH22 | `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `LockPersonality`, `RestrictRealtime`, `SystemCallArchitectures=native` | 2 |

Exposure is the weighted share of missing protection, scaled to 0–10. The bands are:
- OK: under 2.5
- MEDIUM: under 5
- EXPOSED: under 7.5
- UNSAFE: 7.5 and above

The weights are unitharden's own, in the spirit of `systemd-analyze security`. The numbers won't match it exactly.

## systemd's merge rules

These are handled the way systemd handles them:
- Drop-ins in `<unit>.d/*.conf` apply after the main file, in name order.
- An empty assignment (`Key=`) resets a list.
- Capability sets merge across lines, and `~` makes a deny-list.
- `DynamicUser=yes` implies `NoNewPrivileges`, `PrivateTmp`, `ProtectHome=read-only` and `RestrictSUIDSGID`.

The report names any protection that a **drop-in weakened**, with the file and line. Leftover "temporary debug" overrides are a common way hardening gets lost.

## Use

```bash
pip install -e .
unitharden /etc/systemd/system                          # every .service in a directory
unitharden deploy/units/*.service --md report.md --json report.json
unitharden deploy/units --write-dropins fixes/          # fixes/<unit>.d/50-hardening.conf
unitharden deploy/units --fail-above 4                  # CI gate: exit 1 if any unit is above 4.0
```

Each generated drop-in:
- resets list settings before setting them, because a drop-in that only adds to `CapabilityBoundingSet` widens it;
- comments every line that can break a service. For example, `ProtectSystem=strict` needs `ReadWritePaths=`, and `MemoryDenyWriteExecute` breaks JIT runtimes;
- ends with the `systemd-analyze security` command to confirm the result on the host.

Exit codes:
- `1`: a unit is above `--fail-above` (default 5.0);
- `0`: every unit is at or below it;
- `2`: bad input, or no service units were found.

## Example

[examples/units](examples/units) holds four **synthetic** services:

| Unit | What it shows | Exposure |
|---|---|---|
| `worker.service` | No sandboxing at all | 9.2 UNSAFE |
| `backup.service` | Hardened, then undone by a forgotten `10-debug.conf` drop-in | 7.0 EXPOSED |
| `web.service` | The usual half-hardened unit, with `CAP_SETUID` and `CAP_DAC_OVERRIDE` still in the bounding set | 6.6 EXPOSED |
| `api.service` | Fully hardened | 0.0 OK |

For `backup.service`, the report points to the exact drop-in lines that undid it. The full output is in [examples/report.md](examples/report.md). The generated fixes are in [examples/dropins](examples/dropins).

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The 9 tests cover:
- parsing: comments, continuations and empty resets;
- scoring at both ends;
- capability allow-lists, deny-lists and ambient capabilities;
- partial credit for `ProtectSystem`;
- what `DynamicUser` implies;
- drop-in overrides and their origin lines;
- applying the generated drop-in, which brings `web.service` to 0.0;
- the CLI end to end.

MIT licensed. Pure standard library.
