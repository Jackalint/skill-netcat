---
tool: netcat
check: sh -c '(command -v nc >/dev/null 2>&1 && nc -h </dev/null 2>&1 | grep -qi usage) || (command -v ncat >/dev/null 2>&1 && ncat --version >/dev/null 2>&1)'
install: sudo apt-get install -y netcat-openbsd ncat
uninstall: sudo apt-get remove -y netcat-openbsd ncat
gui: false
startup_message: "Installing netcat-openbsd (nc) and ncat (nmap). OpenBSD nc has no -e; use ncat for command execution / shells."
timeout: 120
---
