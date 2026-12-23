# systemd sandboxing report

Exposure runs from 0 (locked down) to 10 (no sandboxing), with its own weights, in the spirit of `systemd-analyze security`.

| Unit | Exposure | Rating | Missing (highest weight first) |
|---|---:|---|---|
| worker.service | 9.2 | UNSAFE | User, CapabilityBoundingSet, NoNewPrivileges, ProtectSystem, ProtectHome, SystemCallFilter ... |
| backup.service | 7.0 | EXPOSED | User, CapabilityBoundingSet, ProtectSystem, ProtectHome, SystemCallFilter, ProtectKernelTunables ... |
| web.service | 6.6 | EXPOSED | CapabilityBoundingSet, ProtectHome, SystemCallFilter, PrivateDevices, RestrictAddressFamilies, ProtectKernelTunables ... |
| api.service | 0.0 | OK | - |

## worker.service: 9.2 UNSAFE

| ID | Setting | Weight | Now | Fix |
|---|---|---:|---|---|
| UH01 | User= / DynamicUser= | 10 | runs as root (no User=) | `DynamicUser=yes` |
| UH14 | CapabilityBoundingSet | 9 | (all capabilities) | `CapabilityBoundingSet=` |
| UH02 | NoNewPrivileges | 8 | unset | `NoNewPrivileges=yes` |
| UH03 | ProtectSystem | 8 | ProtectSystem=no | `ProtectSystem=strict` |
| UH04 | ProtectHome | 6 | ProtectHome=no | `ProtectHome=yes` |
| UH21 | SystemCallFilter | 6 | unset | `SystemCallFilter=<br>SystemCallFilter=@system-service<br>SystemCallFilter=~@privileged @resources<br>SystemCallErrorNumber=EPERM` |
| UH05 | PrivateTmp | 5 | unset | `PrivateTmp=yes` |
| UH06 | PrivateDevices | 5 | unset | `PrivateDevices=yes` |
| UH16 | RestrictAddressFamilies | 5 | unset | `RestrictAddressFamilies=<br>RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| UH07 | ProtectKernelTunables | 4 | unset | `ProtectKernelTunables=yes` |
| UH08 | ProtectKernelModules | 4 | unset | `ProtectKernelModules=yes` |
| UH09 | ProtectKernelLogs | 4 | unset | `ProtectKernelLogs=yes` |
| UH13 | RestrictSUIDSGID | 4 | unset | `RestrictSUIDSGID=yes` |
| UH17 | RestrictNamespaces | 4 | RestrictNamespaces=no | `RestrictNamespaces=yes` |
| UH20 | MemoryDenyWriteExecute | 3 | unset | `MemoryDenyWriteExecute=yes` |
| UH10 | ProtectControlGroups | 2 | unset | `ProtectControlGroups=yes` |
| UH11 | ProtectClock | 2 | unset | `ProtectClock=yes` |
| UH12 | ProtectHostname | 2 | unset | `ProtectHostname=yes` |
| UH18 | LockPersonality | 2 | unset | `LockPersonality=yes` |
| UH19 | RestrictRealtime | 2 | unset | `RestrictRealtime=yes` |
| UH22 | SystemCallArchitectures | 2 | unset | `SystemCallArchitectures=native` |

## backup.service: 7.0 EXPOSED

**Weakened by a drop-in:** User= / DynamicUser= (10-debug.conf:5), ProtectSystem (10-debug.conf:3), ProtectHome (10-debug.conf:4), CapabilityBoundingSet (10-debug.conf:7)

| ID | Setting | Weight | Now | Fix |
|---|---|---:|---|---|
| UH01 | User= / DynamicUser= | 10 | User=root | `DynamicUser=yes` |
| UH14 | CapabilityBoundingSet | 9 | CAP_DAC_OVERRIDE, CAP_SYS_ADMIN | `CapabilityBoundingSet=` |
| UH03 | ProtectSystem | 8 | ProtectSystem=no | `ProtectSystem=strict` |
| UH04 | ProtectHome | 6 | ProtectHome=no | `ProtectHome=yes` |
| UH21 | SystemCallFilter | 6 | unset | `SystemCallFilter=<br>SystemCallFilter=@system-service<br>SystemCallFilter=~@privileged @resources<br>SystemCallErrorNumber=EPERM` |
| UH07 | ProtectKernelTunables | 4 | unset | `ProtectKernelTunables=yes` |
| UH08 | ProtectKernelModules | 4 | unset | `ProtectKernelModules=yes` |
| UH09 | ProtectKernelLogs | 4 | unset | `ProtectKernelLogs=yes` |
| UH13 | RestrictSUIDSGID | 4 | unset | `RestrictSUIDSGID=yes` |
| UH17 | RestrictNamespaces | 4 | RestrictNamespaces=no | `RestrictNamespaces=yes` |
| UH20 | MemoryDenyWriteExecute | 3 | unset | `MemoryDenyWriteExecute=yes` |
| UH10 | ProtectControlGroups | 2 | unset | `ProtectControlGroups=yes` |
| UH11 | ProtectClock | 2 | unset | `ProtectClock=yes` |
| UH12 | ProtectHostname | 2 | unset | `ProtectHostname=yes` |
| UH18 | LockPersonality | 2 | unset | `LockPersonality=yes` |
| UH19 | RestrictRealtime | 2 | unset | `RestrictRealtime=yes` |
| UH22 | SystemCallArchitectures | 2 | unset | `SystemCallArchitectures=native` |

## web.service: 6.6 EXPOSED

| ID | Setting | Weight | Now | Fix |
|---|---|---:|---|---|
| UH14 | CapabilityBoundingSet | 9 | CAP_DAC_OVERRIDE, CAP_SETGID, CAP_SETUID | `CapabilityBoundingSet=<br>CapabilityBoundingSet=CAP_NET_BIND_SERVICE` |
| UH03 | ProtectSystem | 8 | ProtectSystem=full | `ProtectSystem=strict` |
| UH04 | ProtectHome | 6 | ProtectHome=no | `ProtectHome=yes` |
| UH21 | SystemCallFilter | 6 | unset | `SystemCallFilter=<br>SystemCallFilter=@system-service<br>SystemCallFilter=~@privileged @resources<br>SystemCallErrorNumber=EPERM` |
| UH06 | PrivateDevices | 5 | unset | `PrivateDevices=yes` |
| UH16 | RestrictAddressFamilies | 5 | unset | `RestrictAddressFamilies=<br>RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| UH07 | ProtectKernelTunables | 4 | unset | `ProtectKernelTunables=yes` |
| UH08 | ProtectKernelModules | 4 | unset | `ProtectKernelModules=yes` |
| UH09 | ProtectKernelLogs | 4 | unset | `ProtectKernelLogs=yes` |
| UH13 | RestrictSUIDSGID | 4 | unset | `RestrictSUIDSGID=yes` |
| UH17 | RestrictNamespaces | 4 | RestrictNamespaces=no | `RestrictNamespaces=yes` |
| UH20 | MemoryDenyWriteExecute | 3 | unset | `MemoryDenyWriteExecute=yes` |
| UH10 | ProtectControlGroups | 2 | unset | `ProtectControlGroups=yes` |
| UH11 | ProtectClock | 2 | unset | `ProtectClock=yes` |
| UH12 | ProtectHostname | 2 | unset | `ProtectHostname=yes` |
| UH18 | LockPersonality | 2 | unset | `LockPersonality=yes` |
| UH19 | RestrictRealtime | 2 | unset | `RestrictRealtime=yes` |
| UH22 | SystemCallArchitectures | 2 | unset | `SystemCallArchitectures=native` |
