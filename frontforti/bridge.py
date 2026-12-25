#!/usr/bin/python3 -IS
"""One polkit-authorized session. No GUI imports or shell execution.

The GUI sends one JSON request, an acknowledgement for flagged managed
settings, then one line per requested secret. Closing the pipe cancels
the session. Only predefined events and validated fields travel back.
"""

import base64
from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import select
import selectors
import signal
import stat
import subprocess
import sys
import syslog
import time

if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 1 or not sys.flags.isolated or not sys.flags.no_site:
        sys.exit(1)
    sys.path.insert(0, "/usr/lib/frontforti")
    import config
    import linux_security
else:
    from . import config, linux_security

ENV = {"HOME": "/root", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
CLIENTS = ("/usr/bin/openfortivpn", "/usr/sbin/openfortivpn")
HELPER = "/usr/lib/frontforti/bridge.py"
SYSTEM_DIR = "/etc/openfortivpn"
TRACE = {"route-protection", "default-route", "half-routes", "direct-dns", "restore-routes",
         "remove-dns", "logout", "accepted", "dns-supplied", "resolvconf"}
QUIET_OMIT = TRACE | {"password", "pin", "pem", "otp", "cookie", "delay", "gateway", "authenticated",
              "allocated", "interface", "setting-routes", "setting-dns"}


@dataclass(frozen=True)
class ClientInfo:
    version: str
    help_text: str
    flags: frozenset

    def missing(self, options):
        required = {"config"}
        # These settings are handled locally or only exist in native config files.
        local = (config.LOCAL - {"ifname"}) | {"host", "port", "user-agent", "hostcheck",
                                                "check-virtual-desktop", "use-syslog", "cookie-on-stdin"}
        required.update(options.keys() - local)
        if options.get("auth") == "cookie":
            required.add("cookie-on-stdin")
        return sorted(required - self.flags)

    def problem(self, options):
        match = re.fullmatch(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:[-+][0-9A-Za-z.-]+)?", self.version)
        if not match or not self.flags:
            return "unavailable"
        if tuple(map(int, match.groups())) < (1, 24, 2):
            return "outdated"
        if self.missing(options):
            return "unsupported"
        return ""


def inspect_client(binary):
    """Probe only the fixed executable. Never pass a gateway or profile to a probe."""
    def read(flag):
        return subprocess.check_output([binary, flag], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       env=ENV, cwd="/", timeout=2).decode(errors="replace").strip()

    try:
        version, help_text = read("--version"), read("--help")
    except (OSError, subprocess.SubprocessError):
        return ClientInfo("unavailable", "", frozenset())
    flags = re.findall(r"^  (?:-[a-z] (?:<[^>\n]+>, )?)?--([a-z][a-z0-9-]*)", help_text, re.M)
    return ClientInfo(version, help_text, frozenset(flags))


def trusted(path, directory=False):
    s = os.stat(path, follow_symlinks=False)
    right_type = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)
    return right_type and s.st_uid == 0 and not s.st_mode & 0o022


def client_path():
    for path in CLIENTS:
        if os.access(path, os.X_OK) and trusted(path):
            return path
    raise FileNotFoundError()


def sealed(stack, data):
    """Expose a read-only snapshot to the client without writing to disk."""
    fd = os.memfd_create("frontforti", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    stack.callback(os.close, fd)
    os.fchmod(fd, 0o600)
    if os.write(fd, data) != len(data):
        raise OSError()
    os.lseek(fd, 0, os.SEEK_SET)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE
                | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
    return fd


def system_reference(value, *, private=False, log=False):
    """Only root-controlled locations may be reopened by the native client."""
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or path.parts[1:2] in (("proc",), ("sys",), ("dev",)):
        raise ValueError()
    for parent in reversed(path.parents):
        if not trusted(parent, directory=True):
            raise ValueError()
    try:
        info = path.lstat()
    except FileNotFoundError:
        if log:
            return  # A new log below a root-only-writable directory, umask 077.
        raise
    if (info.st_uid or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022
            or (private and (info.st_mode & 0o077 or info.st_nlink != 1))):
        raise ValueError()


def check_references(options):
    for key in config.FILES:
        value = options.get(key)
        if value and not (key == "user-cert" and value.startswith("pkcs11:")):
            system_reference(value, private=key == "user-key")
    if "pppd-call" in options:
        name = options["pppd-call"]
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,126}", name):
            raise ValueError()
        system_reference("/etc/ppp/peers/" + name)
    if "pppd-plugin" in options:
        system_reference(options["pppd-plugin"])
    if "pppd-log" in options:
        path = options["pppd-log"]
        if not re.fullmatch(r"/var/log/[a-zA-Z0-9][a-zA-Z0-9._-]*\.log", path):
            raise ValueError()
        system_reference(path, private=True, log=True)


def managed(name):
    """Read only a root-controlled, non-symlink configuration.

    Treat administrator configurations like programs. They alone may specify
    plugins, legacy TLS, privileged file paths or PPP peer scripts. Never
    combine these with user-selected endpoints or other profile overrides.
    """
    config.validate({"auth": "system", "system": name})
    with linux_security.directory(SYSTEM_DIR, system=True) as parent:
        with linux_security.regular(name, parent=parent, owners={0}) as (stream, info):
            data = linux_security.read_limited(stream, 65536)
    if b"\0" in data or info.st_nlink != 1:
        raise ValueError()
    text = data.decode()
    fields = list(config.parse_lines(text))
    options = dict(fields)
    metadata = config.desktop_fields(text)
    if metadata.get("auth") == "cookie":
        if "saml-login" in options or "cookie-on-stdin" in options:
            raise ValueError()
        options["cookie-on-stdin"] = "1"
    if "use-syslog" in metadata:
        if "use-syslog" in options or metadata["use-syslog"] not in ("0", "1"):
            raise ValueError()
        options["use-syslog"] = metadata["use-syslog"]
    if any(k in config.SECRETS and v for k, v in fields) and info.st_mode & 0o077:
        raise ValueError()
    allowed = ((config.LIMITS.keys() | config.NUMBERS.keys() | config.BOOLEANS | config.SYSTEM_ONLY)
               - config.LOCAL) | {"password", "otp", "pem-passphrase", "pinentry", "cookie-on-stdin", "min-tls"}
    booleans = config.BOOLEANS | {"cookie-on-stdin", "insecure-ssl", "seclevel-1"}
    for key, val in fields:
        if key not in allowed or not config.single_line(val, config.LIMITS.get(key, 2048)):
            raise ValueError()
        if key in booleans and val.lower() not in ("0", "1", "true", "false"):
            raise ValueError()
        if key in config.NUMBERS:
            low, high = config.NUMBERS[key]
            if not re.fullmatch(r"0|[1-9][0-9]{0,4}", val) or not low <= int(val) <= high:
                raise ValueError()
        if key == "trusted-cert" and not re.fullmatch("[0-9a-f]{64}", val):
            raise ValueError()
    if options.get("min-tls", "1.2") not in ("1.0", "1.1", "1.2", "1.3"):
        raise ValueError()
    # Apply the same host, device and smart-card constraints as personal profiles.
    config.validate({k: options[k] for k in ("host", "sni", "pppd-ipparam", "pppd-ifname", *config.FILES)
                     if k in options})
    check_references(options)
    options.setdefault("port", "443")
    # No root desktop pinentry, no raw syslog. Use the same wrappers as for personal settings.
    sanitized = "".join(f"{k} = {v}\n" for k, v in fields
                        if k not in {"pinentry", "use-syslog", "cookie-on-stdin", "host"})
    sanitized += f"host = {options['host']}\n"
    if options.get("cookie-on-stdin", "").lower() in ("1", "true"):
        options["auth"] = "cookie"
    return sanitized.encode(), options


def managed_warnings(options):
    """Only transmit categories. File paths and credentials stay privileged."""
    result = []
    if (any(options.get(k, "0").lower() not in ("0", "false") for k in ("insecure-ssl", "seclevel-1"))
            or options.get("min-tls", "1.2") not in ("1.2", "1.3")
            or "@SECLEVEL" in options.get("cipher-list", "").upper()):
        result.append("legacy")
    if options.get("trusted-cert") or options.get("ca-file"):
        result.append("trust")
    if options.get("pppd-call") or options.get("pppd-plugin"):
        result.append("hooks")
    if options.get("pppd-log"):
        result.append("logging")
    if any(options.get(k) for k in config.SECRETS):
        result.append("credentials")
    return result


def prepare(request, stack, binary):
    if (not isinstance(request, dict) or request.keys() != {"protocol", "profile", "files"}
            or type(request["protocol"]) is not int or request["protocol"] != config.PROTOCOL):
        raise ValueError()
    p = config.validate(request["profile"])
    files = request["files"]
    if not isinstance(files, dict) or set(files) - set(config.FILES):
        raise ValueError()
    env = ENV.copy()
    fds = []
    args = [binary]
    if p["auth"] == "system":
        if files:
            raise ValueError()
        data, options = managed(p["system"])
    else:
        if p["auth"] in ("password", "identity") and not p.get("username"):
            raise ValueError()
        if p.get("proxy") == "environment":
            raise ValueError()
        options = p.copy()
        snapshots = {}
        for key in config.FILES:
            if key in p and p[key].startswith("/"):
                encoded = files.pop(key)
                if not isinstance(encoded, str):
                    raise ValueError()
                raw = base64.b64decode(encoded, validate=True)
                if not 0 < len(raw) <= config.MAX_FILE:
                    raise ValueError()
                if key == "ca-file" and hashlib.sha256(raw).hexdigest() != p.get("ca-sha256"):
                    raise ValueError()
                fd = sealed(stack, raw)
                fds.append(fd)
                snapshots[key] = fd
        if files:
            raise ValueError()
        if "ifname" in p:
            args.append("--ifname=" + p["ifname"])
        if "proxy" in p:
            env["https_proxy"] = p["proxy"]
        # A second -v can print credentials and packet data. Trace adds only
        # predefined events from the first level and never enables raw dumps.
        if p.get("verbosity") in ("detailed", "trace"):
            args.append("-v")
        data = config.native_config(p, runtime=True, file_descriptors=snapshots).encode()
    if options.get("auth") == "cookie":
        args.append("--cookie-on-stdin")
    fd = sealed(stack, data)
    fds.append(fd)
    args.extend(["-c", f"/proc/self/fd/{fd}"])
    return args, env, fds, options


class Output:
    """Parse complete status lines and the client's non-newline prompts."""

    def __init__(self, options):
        self.options = options
        self.buffer = b""
        self.authenticated = False
        self.gateway = False
        self.allocated = False
        self.ask_password = (bool(options.get("username")) and "password" not in options
                             and "saml-login" not in options and options.get("auth") not in ("cookie", "identity"))
        self.otp_requested = False
        self.browser_started = False
        self.first_handshake = True
        self.key_prompts = 0
        self.interface_up = False
        self.connected = False
        self.awaiting_digest = False

    def allow_prompt(self, prompt):
        """The log text alone must never select which credential we ask for."""
        if self.connected:
            return False
        if prompt == "password" and self.first_handshake and self.ask_password:
            self.ask_password = False
            return True
        if prompt == "otp" and self.gateway and not self.authenticated and not self.otp_requested:
            self.otp_requested = True
            return True
        if self.gateway and not self.authenticated:
            return False
        cert = self.options.get("user-cert", "")
        if ((prompt == "pem" and self.options.get("user-key"))
                or (prompt == "pin" and cert.startswith("pkcs11:"))):
            self.key_prompts += 1
            return self.key_prompts <= 2
        return False

    def feed(self, data):
        self.buffer += data
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            event = self.line(line.decode(errors="replace").strip())
            if event:
                yield event
        if len(self.buffer) > 16384:
            raise ValueError()
        partial = self.buffer.decode(errors="replace").lstrip()
        if partial.startswith(("DEBUG:", "ERROR:", "INFO:", "WARN:")):
            return
        prompt = None
        if partial == "VPN account password: ":
            prompt = "password"
        elif partial == "Enter PEM pass phrase: ":
            prompt = "pem"
        elif partial == "Two-factor authentication token: " or partial.startswith(
                (self.options.get("otp-prompt") or "Please", "Please enter one-time password")):
            prompt = "otp"
        elif re.match(r"(?i)^(?:enter .*pin|user pin|pkcs#11.*pin).*:\s*$", partial):
            prompt = "pin"
        if prompt:
            self.buffer = b""
            yield prompt

    def line(self, line):
        # Only the client's first suggestion immediately after a verification
        # failure is usable. Never scrape arbitrary certificate/issuer text.
        if self.awaiting_digest:
            self.awaiting_digest = False
            match = re.fullmatch(r"ERROR:[ \t]+--trusted-cert(?:[ \t]+|=)([a-fA-F0-9]{64})", line)
            if not match:
                return "no-fingerprint"
            return f"fingerprint {self.options['host']} {self.options['port']} {match[1].lower()}"
        if not self.connected and re.match(r"^ERROR:\s+Gateway certificate validation failed(?:,|\.|$)", line):
            # Later failures still stop the session. Require a fresh attempt
            # for review once application data has entered the log stream.
            self.awaiting_digest = self.first_handshake
            return "untrusted"
        if line.startswith("DEBUG:"):
            # Client debug output may include session cookies and SAML URLs.
            # Translate only whole, constant strings to fixed event names.
            message = line[6:].strip()
            if self.options.get("verbosity") == "trace":
                if message.startswith("Found dns server "):
                    return "dns-supplied"
                if message.startswith("resolvconf_call: "):
                    return "resolvconf"
                detail = {
                    "Authentication succeeded": "accepted",
                    "Setting route to vpn server...": "route-protection",
                    "Setting new default route...": "default-route",
                    "Setting new half-internet routes...": "half-routes",
                    "Attempting to modify /etc/resolv.conf directly.": "direct-dns",
                }.get(message)
                if detail:
                    return detail
            return {
                "Resolving gateway host ip": "resolving",
                "Establishing TLS connection": "handshake",
                "Gateway certificate validation succeeded.": "verified",
                "Gateway certificate digest found in white list.": "exception-used",
                "Retrieving configuration": "fetching",
                "Establishing the tunnel": "establishing",
                "Starting IO through the tunnel": "starting-io",
            }.get(message)
        if line.startswith("INFO:"):
            message = line[5:].strip()
            if (not self.browser_started and self.first_handshake and "saml-login" in self.options
                    and message == "Listening for SAML login on port " + self.options["saml-login"]):
                self.browser_started = True
                return "browser " + config.saml_url(self.options)
            if message == "Connected to gateway.":
                self.first_handshake = False
                self.gateway = True
                self.otp_requested = self.authenticated = self.allocated = self.interface_up = False
                return "gateway"
            if message == "Authenticated." and self.gateway:
                self.authenticated = True
                return "authenticated"
            if message == "Remote gateway has allocated a VPN." and self.authenticated:
                self.allocated = True
                return "allocated"
            if message == "Setting new routes...":
                return "setting-routes"
            if message == "Adding VPN nameservers...":
                return "setting-dns"
            if self.options.get("verbosity") == "trace":
                detail = {"Restoring routes...": "restore-routes", "Removing VPN nameservers...": "remove-dns",
                          "Logged out.": "logout"}.get(message)
                if detail:
                    return detail
            if self.allocated and re.fullmatch(r"Interface [a-zA-Z0-9_.:-]+ is UP\.", message):
                self.interface_up = True
                return "interface"
            if message == "Tunnel is up and running." and self.authenticated and self.interface_up:
                self.connected = True
                return "up"
            if (message in ("Closed connection to gateway.", "Cancelling threads...")
                    or message.endswith(" interface down.")):
                self.connected = self.authenticated = self.interface_up = False
                self.allocated = self.gateway = self.first_handshake = False
                return "down"
            if message.startswith("Delaying OTP"):
                return "delay"
        if line.startswith(("WARN:", "ERROR:")):
            # Parsing can continue after a rejected setting. Check these
            # messages before matching words like "pppd" or "resolvconf".
            message = line.partition(":")[2].lstrip()
            if message.startswith(("Ignoring option ", "Ignoring pppd option ")):
                return "unsupported"
            if ("configuration file" in message or message.startswith(
                    ("Bad SAML listen port", "Could not add certificate digest to whitelist."))):
                return "configuration"
            for fragment, code in (
                ("Gateway replied to authentication with an unsupported challenge", "challenge"),
                ("Authentication failed", "denied"),
                ("Could not authenticate", "denied"),
                ("VPN allocation request failed", "allocation-failed"),
                ("Could not get VPN configuration", "fetch-failed"),
                ("Could not start tunnel", "start-tunnel-failed"),
                ("getaddrinfo:", "resolve"),
                ("Failed to bind socket", "portbusy"),
                ("SAML", "samlfailed"),
                ("SSL_connect:", "tls"),
                ("connect:", "unreachable"),
                ("route table is incomplete", "routes"),
                ("No ip address for a route", "routes"),
                ("No mask for a route", "routes"),
                ("Could not delete the current default route", "routes"),
                ("Could not set route", "routes"),
                ("Could not set the new default route", "routes"),
                ("Could not set the new 0.0.0.0/1 route", "routes"),
                ("Could not set the new 128.0.0.0/1 route", "routes"),
                ("Could not restore default route", "cleanup"),
                ("Could not delete route", "cleanup"),
                ("Protecting tunnel route has failed", "routes"),
                ("resolv", "resolver"),
                ("SSL_", "tls"),
                ("PKCS11", "tls"),
                ("pppd", "ppp"),
                ("Bad ", "configuration"),
            ):
                if fragment in line:
                    return code
            if line.startswith("ERROR:"):
                return "error"
            return "warning"
        return None


def parent_death_handler():
    """The isolated helper is single-threaded. Arm the client before exec."""
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl

    def arm():
        # Linux PR_SET_PDEATHSIG. Check for a parent that died during fork.
        if prctl(1, signal.SIGINT, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(1)

    return arm


def stop_client(proc):
    """Drain output while waiting so a full pipe cannot stall network cleanup."""
    warning = None
    parser = Output({})
    for sig, timeout in ((signal.SIGINT, 12), (signal.SIGTERM, 3)):
        if proc.poll() is not None:
            return warning
        proc.send_signal(sig)
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            if not select.select([proc.stdout], [], [], min(0.2, remaining))[0]:
                if proc.poll() is not None:
                    return warning
                continue
            data = os.read(proc.stdout.fileno(), 8192)
            if not data:
                try:
                    proc.wait(timeout=remaining)
                    return warning
                except subprocess.TimeoutExpired:
                    break
            try:
                if any(e in ("routes", "resolver", "cleanup") for e in parser.feed(data)):
                    warning = "cleanup"
            except ValueError:
                parser = Output({})
        warning = "cleanup"
    proc.kill()
    proc.wait()
    return "forced"


def clear_code(code):
    code[:] = b"\0" * len(code)
    code.clear()


def read_early_code(control, code, stopping):
    limit = config.SECRET_LIMITS["otp"] + 1
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and not stopping():
        if not select.select([control], [], [], 0.4)[0]:
            continue
        part = os.read(control, limit + 1)
        if not part:
            return False
        code.extend(part)
        if len(code) > limit:
            raise ValueError()
        if b"\n" in code:
            if (len(code) < 2 or not code.endswith(b"\n")
                    or not config.single_line(code[:-1].decode(), limit - 1)):
                raise ValueError()
            return True
    return False


def supervise(proc, options, control, emit, stopping, early_code):
    parser = Output(options)
    expires = time.monotonic() + 60
    pending = None
    response = b""
    with selectors.DefaultSelector() as poll:
        poll.register(control, selectors.EVENT_READ)
        poll.register(proc.stdout, selectors.EVENT_READ)
        if options.get("auth") == "cookie":
            pending = "cookie"
            emit(pending)
        while not stopping():
            ready = poll.select(0.4)
            if early_code and time.monotonic() >= expires:
                clear_code(early_code)
            if not ready and proc.poll() is not None:
                return
            for key, _ in ready:
                data = os.read(key.fd, 8192)
                if not data:
                    return
                if key.fd == control:
                    if not pending:
                        return
                    response += data
                    if len(response) > config.SECRET_LIMITS[pending] + 1:
                        raise ValueError()
                    if b"\n" not in response:
                        continue
                    secret = response[:-1]
                    if (not response.endswith(b"\n") or not config.single_line(
                            secret.decode("utf-8"), config.SECRET_LIMITS[pending])
                            or not secret and pending != "password"):
                        raise ValueError()
                    # --cookie-on-stdin performs one raw read, without trimming LF.
                    proc.stdin.write(secret if pending == "cookie" else response)
                    proc.stdin.flush()
                    secret = response = data = b""
                    pending = None
                else:
                    for event in parser.feed(data):
                        if event == "no-fingerprint":
                            return
                        if early_code and event in ("authenticated", "down", "untrusted", "denied", "resolve",
                                                    "unreachable", "error", "tls", "configuration"):
                            clear_code(early_code)
                        if event in config.SECRET_LIMITS:
                            if pending or not parser.allow_prompt(event):
                                raise ValueError()
                            if event == "otp" and early_code:
                                # Only answer a valid challenge, once. No code in argv,
                                # the native configuration, or persistent retries.
                                proc.stdin.write(early_code)
                                proc.stdin.flush()
                                clear_code(early_code)
                                continue
                            pending = event
                        emit(event)
                        # Never proceed with partial settings or let persistent
                        # mode retry a certificate failure or explicit denial.
                        if (event.startswith("fingerprint ")
                                or event in ("denied", "challenge", "unsupported", "configuration")
                                or (event == "untrusted" and not parser.awaiting_digest)):
                            return


def read_request(control, stopping=lambda: False):
    buf = bytearray()
    deadline = time.monotonic() + 30
    while len(buf) < config.MAX_REQUEST and time.monotonic() < deadline and not stopping():
        if not select.select([control], [], [], 0.5)[0]:
            continue
        chunk = os.read(control, min(65536, config.MAX_REQUEST - len(buf)))
        if not chunk:
            return None
        buf.extend(chunk)
        if b"\n" in chunk:
            if not buf.endswith(b"\n") or buf.count(b"\n") != 1:
                raise ValueError()
            return config.parse_json(buf)
    raise ValueError()


def run(control, binary, send):
    stopped = False

    def interrupt(*_):
        nonlocal stopped
        stopped = True

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, interrupt)
    send(f"ready {config.PROTOCOL}")
    request = read_request(control, lambda: stopped)
    if not request or stopped:
        return 0
    with ExitStack() as stack:
        args, env, fds, opts = prepare(request, stack, binary)
        problem = inspect_client(binary).problem(opts)
        if problem:
            send(problem)
            return 1
        managed_profile = request["profile"].get("auth", "").strip() == "system"
        del request
        if managed_profile:
            warnings = managed_warnings(opts)
            send(" ".join(["managed", opts["host"], opts["port"], *warnings]))
            if warnings:
                deadline = time.monotonic() + 120
                while not stopped and time.monotonic() < deadline:
                    if select.select([control], [], [], 0.5)[0]:
                        if os.read(control, 16) != b"continue\n":
                            return 1
                        break
                else:
                    return 1
        if stopped:
            return 1
        log = opts.get("use-syslog", "").lower() in ("1", "true")

        def emit(event):
            send(event)
            if log and (opts.get("verbosity") != "quiet" or event.split(" ", 1)[0] not in QUIET_OMIT):
                syslog.syslog(syslog.LOG_INFO, "FrontForti " + event.split(" ", 1)[0])

        early_code = bytearray()
        if opts.get("otp-before") == "1":
            stack.callback(clear_code, early_code)
            emit("otp")
            if not read_early_code(control, early_code, lambda: stopped):
                return 1
        proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=env, cwd="/", pass_fds=fds,
                                start_new_session=True, bufsize=0,
                                preexec_fn=parent_death_handler())
        try:
            supervise(proc, opts, control, emit, lambda: stopped, early_code)
        finally:
            # Closing the child's output pipe early can interrupt its cleanup.
            warning = stop_client(proc)
            proc.stdout.close()
            proc.stdin.close()
            if warning:
                emit(warning)
        return 0 if proc.returncode == 0 else 1


def main():
    os.umask(0o077)
    linux_security.protect_memory()
    try:
        binary = client_path()
    except OSError:
        print("missing", flush=True)
        return 1
    try:
        return run(0, binary, lambda event: print(event, flush=True))
    except (ValueError, OSError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        # No exception text, native output or JSON contents on either pipe.
        try:
            print("invalid", flush=True)
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
