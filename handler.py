import ipaddress
import os
import shlex
import shutil
import subprocess

from modules.elevate import run_maybe_elevated
from modules.log_bridge import log_error, log_warn


VALID_MODES = ("connect", "listen", "send-file", "recv-file", "port-scan")


def _detect_variant():
    """Return (binary_path, variant) where variant is 'ncat'|'openbsd'|'traditional'|None."""
    ncat = shutil.which("ncat")
    if ncat:
        return ncat, "ncat"
    nc = shutil.which("nc") or shutil.which("netcat")
    if not nc:
        return None, None
    try:
        out = subprocess.run([nc, "-h"], capture_output=True, text=True, timeout=5)
        blob = (out.stdout + out.stderr).lower()
        if "openbsd" in blob or "-n\t" in blob or "no dns" in blob:
            return nc, "openbsd"
        if "[-e filename]" in blob or "gnu netcat" in blob or "traditional" in blob:
            return nc, "traditional"
    except Exception:
        pass
    # Fall back: assume openbsd on Debian/Ubuntu default
    return nc, "openbsd"


def _looks_like_ip(s):
    """Heuristic: True iff `s` parses as an IPv4 or IPv6 address (no DNS lookup)."""
    if not s:
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except (ValueError, TypeError):
        return False


def _valid_port(p):
    try:
        n = int(p)
        return 1 <= n <= 65535
    except Exception:
        return False


def handle_netcat(args):
    mode = args.get("mode", "")
    target = args.get("target", "") or ""
    port = args.get("port", 0)
    port_range = args.get("port_range", "") or ""
    command = args.get("command", "") or ""
    file_path = args.get("file_path", "") or ""
    input_data = args.get("input_data", None)
    keep_open = bool(args.get("keep_open", False))
    udp = bool(args.get("udp", False))
    ipv4 = bool(args.get("ipv4", False))
    ipv6 = bool(args.get("ipv6", False))
    source_address = args.get("source_address", "") or ""
    source_port = args.get("source_port", 0)
    zero_io = bool(args.get("zero_io", False))
    randomize = bool(args.get("randomize", False))
    interval = args.get("interval", None)
    shutdown_on_eof = bool(args.get("shutdown_on_eof", False))
    wait_timeout = args.get("wait_timeout", None)
    proxy = args.get("proxy", "") or ""
    proxy_protocol = args.get("proxy_protocol", "") or ""
    tls = bool(args.get("tls", False))
    tls_cert = args.get("tls_cert", "") or ""
    tls_key = args.get("tls_key", "") or ""
    tls_verify_name = args.get("tls_verify_name", "") or ""
    unix_socket = bool(args.get("unix_socket", False))
    ttl = args.get("ttl", None)
    min_ttl = args.get("min_ttl", None)
    socket_debug = bool(args.get("socket_debug", False))
    tcp_md5 = args.get("tcp_md5", "") or ""
    telnet = bool(args.get("telnet", False))
    verbose = bool(args.get("verbose", False))
    extra_args = args.get("extra_args", "") or ""
    timeout = args.get("timeout", 30)

    if mode not in VALID_MODES:
        return f"Error: Unknown mode '{mode}'. Use one of: {', '.join(VALID_MODES)}"

    nc_bin, variant = _detect_variant()
    if not nc_bin:
        return "Error: netcat not found. Install with: sudo apt-get install -y netcat-openbsd ncat"

    # Command exec requires ncat. If user requested it under openbsd nc, try to upgrade.
    if command and variant != "ncat":
        upgraded = shutil.which("ncat")
        if upgraded:
            nc_bin, variant = upgraded, "ncat"
        else:
            return ("Error: 'command' (shell exec via -e) requires ncat, but only OpenBSD nc is installed. "
                    "Install ncat: sudo apt-get install -y ncat, or use the FIFO reverse-shell workaround.")

    # Numeric args that get str(int(...))'d into argv further down — validate
    # them up front so bad input returns a clear error instead of an
    # unhandled ValueError once cmd-building starts.
    for _name, _val in (("wait_timeout", wait_timeout), ("ttl", ttl), ("min_ttl", min_ttl)):
        if _val is not None:
            try:
                int(_val)
            except (TypeError, ValueError):
                return f"Error: '{_name}' must be an integer, got {_val!r}"

    # Port validation. AF_UNIX (-U) sockets have no port; `target` carries the
    # socket path instead, so the numeric port requirement doesn't apply.
    if mode in ("connect", "listen", "send-file", "recv-file") and not unix_socket:
        if not _valid_port(port):
            return "Error: 'port' must be an integer 1-65535"
        port = int(port)

    if mode == "port-scan":
        if not port_range and not _valid_port(port):
            return "Error: 'port_range' (e.g. '20-30' or '22,80,443') required for port-scan"

    if mode in ("connect", "send-file", "port-scan") and not target:
        return f"Error: 'target' required for mode '{mode}'"
    if unix_socket and mode in ("listen", "recv-file") and not target:
        return f"Error: 'target' (socket path) required for mode '{mode}' with unix_socket=true"

    if mode in ("send-file",) and not file_path:
        return "Error: 'file_path' required for send-file"
    if mode in ("recv-file",) and not file_path:
        return "Error: 'file_path' required for recv-file"
    if mode == "send-file" and not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    # Privileged-port elevation is now declarative: SKILL.md declares
    # `port < 1024`, the pipeline injects args["_need_root"], and the shared
    # facade (run_maybe_elevated) applies sudo-or-not. Only the bind paths
    # (listen / recv-file) forward it; connect / send-file / port-scan never
    # bind locally, so they always run bare regardless of the port value.
    need_root = bool(args.get("_need_root", False)) and mode in ("listen", "recv-file")

    cmd = [nc_bin]

    # Generic flags
    if verbose:
        cmd.append("-v")
    if udp:
        cmd.append("-u")
    if ipv4:
        cmd.append("-4")
    if ipv6:
        cmd.append("-6")
    if unix_socket:
        cmd.append("-U")
    if randomize:
        cmd.append("-r")
    if shutdown_on_eof:
        cmd.append("-N")
    if socket_debug:
        cmd.append("-D")
    if telnet:
        cmd.append("-t")
    if keep_open:
        cmd.append("-k")
    if zero_io and mode != "port-scan":
        cmd.append("-z")

    if source_address:
        cmd.extend(["-s", source_address])
    if _valid_port(source_port):
        cmd.extend(["-p", str(int(source_port))])
    if wait_timeout is not None:
        cmd.extend(["-w", str(int(wait_timeout))])
    if interval is not None:
        cmd.extend(["-i", str(interval)])
    if proxy:
        cmd.extend(["-x", proxy])
    if proxy_protocol:
        cmd.extend(["-X", str(proxy_protocol)])
    if ttl is not None:
        cmd.extend(["-M", str(int(ttl))])
    if min_ttl is not None:
        cmd.extend(["-m", str(int(min_ttl))])
    if tcp_md5:
        cmd.extend(["-S", tcp_md5])

    # TLS — flag names differ between variants
    if tls:
        if variant == "ncat":
            cmd.append("--ssl")
            if tls_cert:
                cmd.extend(["--ssl-cert", tls_cert])
            if tls_key:
                cmd.extend(["--ssl-key", tls_key])
        else:
            cmd.append("-c")
            if tls_cert:
                cmd.extend(["-C", tls_cert])
            if tls_key:
                cmd.extend(["-K", tls_key])
            if tls_verify_name and not command:
                cmd.extend(["-e", tls_verify_name])

    # Command exec (ncat only)
    if command:
        cmd.extend(["-e", command])

    # Mode-specific args
    stdin_handle = None
    stdout_handle = None
    stdin_text = input_data

    if mode == "listen":
        cmd.append("-l")
        if unix_socket:
            cmd.append(target)
        else:
            cmd.append(str(port))
    elif mode == "connect":
        # Only suppress DNS when target is already a numeric IP (v4 or v6).
        # Adding -n unconditionally would break hostname connects.
        if not unix_socket:
            if _looks_like_ip(target):
                cmd.append("-n")
            cmd.extend([target, str(port)])
        else:
            cmd.append(target)
    elif mode == "send-file":
        # Connect-and-send: stdin from file
        if unix_socket:
            cmd.append(target)
        else:
            cmd.extend([target, str(port)])
        try:
            stdin_handle = open(file_path, "rb")
        except OSError as e:
            return f"Error: cannot open {file_path}: {e}"
    elif mode == "recv-file":
        cmd.append("-l")
        if unix_socket:
            cmd.append(target)
        else:
            cmd.append(str(port))
        # The facade captures nc's stdout (it cannot take a live file handle),
        # so we persist the received bytes ourselves after the run. Probe
        # writability up front to preserve the early, friendly error.
        try:
            with open(file_path, "wb"):
                pass
        except OSError as e:
            return f"Error: cannot open {file_path} for write: {e}"
    elif mode == "port-scan":
        cmd.append("-z")
        if "-v" not in cmd:
            cmd.append("-v")
        spec = port_range or str(port)
        # Expand comma list into multiple invocations? nc supports a single range arg.
        # Pass through as-is; openbsd nc accepts 'lo-hi'. For comma-lists fall back to a loop.
        if "," in spec:
            return _scan_comma_list(cmd, target, spec, timeout)
        cmd.extend([target, spec])

    # Extra raw args
    if extra_args:
        try:
            cmd.extend(shlex.split(extra_args))
        except ValueError as e:
            return f"Error: cannot parse extra_args: {e}"

    try:
        if stdin_handle is not None:
            # send-file streams a local file into nc's stdin (a connect op that
            # never binds locally); the facade cannot take a live file handle,
            # so run it bare — send-file never needs root.
            proc = subprocess.run(
                cmd,
                shell=False,
                stdin=stdin_handle,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=max(1, int(timeout)),
            )
        elif mode == "recv-file":
            # Bind path: route through the facade (forwards _need_root). The
            # facade captures stdout as bytes; we write them to file below.
            proc = run_maybe_elevated(
                cmd,
                need_root=need_root,
                timeout=max(1, int(timeout)),
                text=False,
                return_completed=True,
            )
            if isinstance(proc, str):
                return proc
        else:
            # connect / listen / port-scan: capture stdout+stderr separately.
            # listen forwards _need_root; the others carry need_root=False.
            proc = run_maybe_elevated(
                cmd,
                need_root=need_root,
                timeout=max(1, int(timeout)),
                text=True,
                return_completed=True,
                input=(stdin_text if stdin_text is not None else None),
            )
            if isinstance(proc, str):
                return proc
    except subprocess.TimeoutExpired:
        if mode in ("listen", "recv-file"):
            return f"Netcat listener timed out after {timeout}s — no connection received."
        return f"Error: Netcat timed out after {timeout} seconds."
    except FileNotFoundError:
        return "Error: netcat binary disappeared. Install with: sudo apt-get install -y netcat-openbsd ncat"
    except Exception as e:
        log_error("netcat handler failed", exception=e, extra={"mode": mode})
        return f"Error running netcat: {e}"
    finally:
        for h in (stdin_handle, stdout_handle):
            try:
                if h:
                    h.close()
            except Exception:
                pass

    if mode == "recv-file":
        raw = proc.stdout or b""
        err = (proc.stderr or b"")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            return f"Error (exit {proc.returncode}): {err.strip() or 'nc failed'}"
        try:
            with open(file_path, "wb") as fh:
                fh.write(raw)
        except OSError as e:
            return f"Error: cannot write {file_path}: {e}"
        return f"File received: {file_path} ({len(raw)} bytes). {err.strip()}"

    out = (proc.stdout or "")
    err = (proc.stderr or "")
    combined = (out + ("\n" + err if err else "")).strip()

    if mode == "port-scan":
        open_ports = _parse_open_ports(err + "\n" + out)
        header = f"Port scan {target} {port_range or port}: {len(open_ports)} open"
        if open_ports:
            return header + "\n" + ", ".join(str(p) for p in open_ports)
        return header + "\n(no open ports detected)\n" + (combined[:1000] if combined else "")

    if not combined:
        if mode in ("listen", "recv-file"):
            return "Netcat listener exited with no data received."
        return f"Netcat completed (exit {proc.returncode}). No output."

    if len(combined) > 4000:
        combined = combined[:4000] + "\n... [truncated]"
    if proc.returncode != 0 and not combined.lower().startswith("error"):
        combined = f"(exit {proc.returncode})\n" + combined
    return combined


def _scan_comma_list(base_cmd, target, spec, timeout):
    """Run -z scans across a comma-separated port list, aggregate open ports."""
    open_ports = []
    errors = []
    deadline_per_port = max(1, int(timeout) // max(1, len(spec.split(","))))
    for piece in spec.split(","):
        piece = piece.strip()
        if not piece:
            continue
        cmd = list(base_cmd) + [target, piece]
        try:
            proc = subprocess.run(cmd, shell=False, capture_output=True, text=True,
                                  timeout=deadline_per_port)
            found = _parse_open_ports((proc.stderr or "") + "\n" + (proc.stdout or ""))
            open_ports.extend(found)
        except subprocess.TimeoutExpired:
            errors.append(f"{piece}: timeout")
        except Exception as e:
            log_warn("netcat port-scan piece failed", extra={"piece": piece, "err": str(e)})
            errors.append(f"{piece}: {e}")
    header = f"Port scan {target} [{spec}]: {len(open_ports)} open"
    body = ", ".join(str(p) for p in sorted(set(open_ports))) if open_ports else "(no open ports)"
    tail = ("\nErrors: " + "; ".join(errors)) if errors else ""
    return f"{header}\n{body}{tail}"


def _parse_open_ports(text):
    """Parse 'Connection to X port Y [tcp/*] succeeded!' style lines from nc -vz."""
    ports = []
    for line in (text or "").splitlines():
        low = line.lower()
        if "succeeded" in low or "open" in low:
            # naive number extraction
            tokens = line.replace("[", " ").replace("]", " ").split()
            for tok in tokens:
                if tok.isdigit():
                    n = int(tok)
                    if 1 <= n <= 65535:
                        ports.append(n)
                        break
    return ports
