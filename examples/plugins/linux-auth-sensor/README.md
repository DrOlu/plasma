# linux-auth-sensor

Bounded Linux `auth.log` sensor for mixed estates. Parses `sshd` failures
(4625), acceptances (4624) and `sudo` commands (process) into the same
normalized event shape the Windows identity collector emits, so the swarm
and estate detectors read a Linux host the same way.

```sh
plasma plugin install examples/plugins/linux-auth-sensor
plasma plugin enable linux-auth-sensor
PLASMA_AUTH_LOG=/var/log/auth.log plasma plugin run linux-auth-sensor --events data/events.jsonl
```

Options (environment): `PLASMA_AUTH_LOG` (default `/var/log/auth.log`),
`PLASMA_AUTH_HOST` (default hostname), `PLASMA_PLUGIN_MAX_EVENTS` (cap).
Reads at most the last 4 MB and emits at most the cap — no state, no network.
