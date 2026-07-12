<div align="center">

# `netcat`

### netcat

_TCP/UDP swiss-army-knife — connect, listen, port-scan, file transfer, banner grab, TLS probe, reverse/bind shells (via ncat)_

[![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE+ATT%26CK&message=Command+and+Control&color=8b5a2b&style=for-the-badge)](https://attack.mitre.org/tactics/TA0011/) ![approval](https://img.shields.io/static/v1?label=approval&message=required&color=critical&style=for-the-badge) ![root](https://img.shields.io/static/v1?label=root&message=conditional&color=orange&style=for-the-badge)

</div>

---

## Overview

Use netcat for raw TCP/UDP I/O, listeners, port scans, file transfer, banner grabs, TLS probes, and reverse/bind shells.

## At a Glance

| Property | Value |
| :--- | :--- |
| **MITRE ATT&CK Tactic** | [Command and Control](https://attack.mitre.org/tactics/TA0011/) (`TA0011`) |
| **Requires Approval** | Yes |
| **Requires Root** | Conditional |
| **Install Timeout** | `120s` |

## Installation

<details open>
<summary><b>&nbsp;Install</b></summary>

```bash
sudo apt-get install -y netcat-openbsd ncat
```

</details>

<details>
<summary><b>&nbsp;Verify installation</b></summary>

```bash
sh -c '(command -v nc >/dev/null 2>&1 && nc -h </dev/null 2>&1 | grep -qi usage) || (command -v ncat >/dev/null 2>&1 && ncat --version >/dev/null 2>&1)'
```

</details>

<details>
<summary><b>&nbsp;Uninstall</b></summary>

```bash
sudo apt-get remove -y netcat-openbsd ncat
```

</details>

> [!NOTE]
> Installing netcat-openbsd (nc) and ncat (nmap). OpenBSD nc has no -e; use ncat for command execution / shells.

## Documentation

| File | Contents |
| :--- | :--- |
| [`SKILL.md`](SKILL.md) | Parameter reference, returns, examples, edge cases |
| [`INSTALL.md`](INSTALL.md) | Install / uninstall pipeline |
| [`handler.py`](handler.py) | Python implementation |

---

<div align="center">

<sub>Part of the <b>OpenWar</b> <code>skills/tools</code> collection</sub>

</div>
