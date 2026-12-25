"""The profile format and trust boundary shared by the GUI and the helper.

All values are single lines of text. Only explicitly allowed options are
serialized. File names from personal profiles are never opened by root.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address
import json
import re
import unicodedata
from urllib.parse import quote, unquote_to_bytes

AUTH = {
    "password": "Username and password",
    "identity": "Username only",
    "saml": "Browser sign-in (SAML)",
    "cert": "Client certificate or smart card",
    "cookie": "Session cookie",
    "system": "Administrator configuration",
}
THEMES = ("Light", "Dark", "OLED")
FILES = ("ca-file", "user-cert", "user-key")
BOOLEANS = {
    "no-ftm-push", "set-routes", "half-internet-routes", "set-dns",
    "pppd-use-peerdns", "pppd-accept-remote", "use-resolvconf", "use-syslog",
}
LIMITS = {
    "name": 96, "host": 253, "username": 64, "realm": 63, "otp-prompt": 120,
    "sni": 253, "ifname": 15, "pppd-ifname": 15, "pppd-ipparam": 128,
    "user-agent": 256, "hostcheck": 255, "check-virtual-desktop": 255,
    "cipher-list": 512, "trusted-cert": 4096, "proxy": 270, "system": 128, "ca-sha256": 64,
    **dict.fromkeys(FILES, 2048),
}
NUMBERS = {"port": (1, 65535), "saml-login": (1024, 65535),
           "otp-delay": (0, 86400), "persistent": (0, 86400)}
CHOICES = {"auth": tuple(AUTH), "min-tls": ("1.2", "1.3"),
           "pinentry": ("pinentry-qt", "pinentry-gnome3", "pinentry-gtk", "pinentry-gtk-2",
                        "pinentry-qt5", "pinentry-qt6", "pinentry-gtk2", "pinentry-efl",
                        "pinentry-fltk", "pinentry"),
           "otp-before": ("1",),
           "verbosity": ("normal", "quiet", "detailed", "trace")}
LOCAL = {"name", "auth", "proxy", "ifname", "pinentry", "system", "verbosity", "ca-sha256", "otp-before"}
SECRETS = {"password", "otp", "pem-passphrase", "cookie"}
DESKTOP_FIELDS = ("name", "auth", "ifname", "proxy", "pinentry", "verbosity", "use-syslog", "otp-before")
REVIEW_FIELDS = (*FILES, "trusted-cert", "pinentry", "proxy", "ifname", "use-syslog")
SECRET_LIMITS = {"password": 255, "otp": 63, "pem": 31, "pin": 63, "cookie": 4084}
SYSTEM_ONLY = {"pppd-log", "pppd-call", "pppd-plugin", "insecure-ssl", "seclevel-1"}
MAX_FILE = 2 * 1024 * 1024
MAX_REQUEST = 9 * 1024 * 1024
PROTOCOL = 4
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
SHA256 = re.compile(r"[a-fA-F0-9]{64}")


def single_line(value, limit):
    return (isinstance(value, str) and len(value) <= limit
            and not any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zp", "Zl") for c in value)
            and len(value.encode()) <= limit)


def valid_host(value):
    labels = value.split(".")
    if len(value) > 253 or not all(HOST_LABEL.fullmatch(s) for s in labels):
        return False
    # Avoid disagreement between browsers, libc and the VPN client about
    # non-canonical numeric addresses (short forms, hex or leading zeros).
    if all(re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)", s) for s in labels):
        try:
            return str(IPv4Address(value)) == value
        except ValueError:
            return False
    return True


def parse_json(data):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate JSON key.")
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


@dataclass(frozen=True)
class Certificate:
    """The leaf certificate OpenFortiVPN rejected during this attempt."""
    host: str
    port: str
    digest: str

    @classmethod
    def parse(cls, message, profile):
        fields = message.split(" ")
        if len(fields) != 3:
            return None
        host, port, digest = fields
        if (not valid_host(host) or not re.fullmatch("[1-9][0-9]{0,4}", port)
                or int(port) > 65535 or not SHA256.fullmatch(digest)):
            return None
        if (host, port) != (profile.get("host"), profile.get("port")):
            return None
        return cls(host, port, digest.lower())

    def can_trust(self, profile):
        return (profile["auth"] != "system" and (self.host, self.port) == (profile["host"], profile["port"])
                and self.digest not in fingerprints(profile) and bool(SHA256.fullmatch(self.digest)))

    def add_to(self, profile):
        if not self.can_trust(profile):
            raise ValueError("This certificate cannot be added to the profile.")
        return validate({**profile, "trusted-cert": ",".join([*fingerprints(profile), self.digest])})


def fingerprints(profile):
    return profile["trusted-cert"].split(",") if profile.get("trusted-cert") else []


def normalize_digests(value):
    result = []
    for item in re.split(r"[ ,]+", value.strip()):
        if re.fullmatch(r"(?:[a-fA-F0-9]{2}:){31}[a-fA-F0-9]{2}", item):
            item = item.replace(":", "")
        if not SHA256.fullmatch(item):
            raise ValueError("Use 64 hexadecimal digits per SHA-256 fingerprint, separated by commas.")
        result.append(item.lower())
    return ",".join(dict.fromkeys(result))


def valid_token_uri(uri):
    """RFC 7512 path selectors only. Never accept queries, modules or PIN sources."""
    if uri == "pkcs11:":
        return True
    if not uri.startswith("pkcs11:"):
        return False
    seen = set()
    for part in uri[7:].split(";"):
        key, sep, value = part.partition("=")
        if not sep or key in seen or not re.fullmatch(r"(?:[a-zA-Z0-9._~,:+@-]|%[a-fA-F0-9]{2})+", value):
            return False
        seen.add(key)
        if key == "id":
            continue  # CKA_ID is binary, including zero bytes.
        if key == "slot-id":
            if not re.fullmatch("[0-9]{1,20}", value) or int(value) >= 2**64:
                return False
        elif key == "library-version":
            if not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3})?", value) or any(
                    int(n) > 255 for n in value.split(".")):
                return False
        elif key == "type":
            if value not in ("cert", "private", "public", "secret-key", "data"):
                return False
        elif key in ("token", "object", "serial", "manufacturer", "model", "slot-description",
                     "slot-manufacturer", "library-description", "library-manufacturer"):
            try:
                decoded = unquote_to_bytes(value).decode("utf-8")
            except UnicodeError:
                return False
            if not single_line(decoded, 2048) or any(c in decoded for c in ";?="):
                return False
        else:
            return False
    return True


def validate(profile):
    """Return a normalized copy or fail closed, including on unknown keys."""
    if not isinstance(profile, dict):
        raise ValueError("Invalid profile.")
    p = {}
    for key, value in profile.items():
        if key not in LIMITS and key not in BOOLEANS and key not in NUMBERS and key not in CHOICES:
            raise ValueError("Unsupported profile setting. Use an administrator configuration for privileged options.")
        if not single_line(value, LIMITS.get(key, 32)):
            raise ValueError(f"Check the length and characters in {key}.")
        value = value.strip()
        if not value:
            continue
        if key in BOOLEANS and value not in ("0", "1"):
            raise ValueError(f"Use 0 or 1 for {key}.")
        if key in NUMBERS:
            low, high = NUMBERS[key]
            if not re.fullmatch("[0-9]+", value) or not low <= int(value) <= high:
                raise ValueError(f"Set {key} between {low} and {high}.")
            value = str(int(value))  # openfortivpn parses a leading zero as octal
        if key in CHOICES and value not in CHOICES[key]:
            raise ValueError(f"Unsupported {key} selection.")
        p[key] = value

    auth = p.setdefault("auth", "password")
    if auth == "system":
        if p.keys() - {"system", "auth", "name", "pinentry"}:
            raise ValueError("Administrator configurations cannot be overridden.")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", p.get("system", "")):
            raise ValueError("Enter a file name from /etc/openfortivpn, without a path.")
        return p
    if "system" in p:
        raise ValueError("Choose administrator configuration to use a system profile.")
    if not valid_host(p.get("host", "")):
        raise ValueError("Enter a gateway hostname or IPv4 address without a scheme, path or port.")
    p.setdefault("port", "443")
    if auth == "saml":
        p.setdefault("saml-login", "8020")
    elif "saml-login" in p:
        raise ValueError("Select browser sign-in to set a SAML port.")
    if auth == "cert" and not p.get("user-cert"):
        raise ValueError("Choose a client certificate or smart card on the Security tab.")
    if auth not in ("password", "identity") and "username" in p:
        raise ValueError("Only account sign-in takes a username.")
    if "otp-before" in p and (auth not in ("password", "identity", "cert") or p.get("no-ftm-push") != "1"):
        raise ValueError("Early code entry requires one-time code authentication.")
    if "sni" in p and not valid_host(p["sni"]):
        raise ValueError("Invalid TLS server name.")
    if "proxy" in p and p["proxy"] != "environment":
        match = re.fullmatch(r"(?:http://)?([^:]+):([0-9]{1,5})", p["proxy"])
        if not match or not valid_host(match[1]) or not 1 <= int(match[2]) <= 65535:
            raise ValueError("Enter an HTTP proxy as host:port without credentials.")
        p["proxy"] = f"http://{match[1]}:{int(match[2])}"
    for key in ("ifname", "pppd-ifname", "pppd-ipparam"):
        if key in p and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:=-]*", p[key]):
            raise ValueError(f"Invalid characters in {key}.")
    if "trusted-cert" in p:
        p["trusted-cert"] = normalize_digests(p["trusted-cert"])
    if "ca-sha256" in p and ("ca-file" not in p or not SHA256.fullmatch(p["ca-sha256"])):
        raise ValueError("Invalid CA bundle approval.")
    if "cipher-list" in p:
        ciphers = p["cipher-list"]
        included = [item for item in ciphers.split(":") if not item.startswith("!")]
        if (len(ciphers) > 480 or not re.fullmatch(r"[A-Za-z0-9_:+!.-]+", ciphers)
                or any(re.search(r"(?i)null|export|anonymous|adh-|aecd[h]-", item) for item in included)):
            raise ValueError("Check the cipher list. Legacy TLS settings require an administrator configuration.")
    for key in FILES:
        if key not in p:
            continue
        if key == "user-cert" and p[key].startswith("pkcs11:"):
            if not valid_token_uri(p[key]) or "user-key" in p:
                raise ValueError("Use a PKCS#11 token selector without a module, PIN or separate key.")
        elif (not p[key].startswith("/") or ".." in p[key].split("/")
              or p[key].lstrip("/").split("/", 1)[0] in ("dev", "proc", "sys")):
            raise ValueError(f"Choose an absolute local file path for {key}.")
    if "user-key" in p and "user-cert" not in p:
        raise ValueError("Choose the certificate that goes with the private key.")
    return p


def title(profile):
    return profile.get("name") or profile.get("host") or profile["system"]


def resolve_proxy(profile, environ):
    if profile.get("proxy") != "environment":
        return profile
    for key in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        if environ.get(key):
            proxy = environ[key].removesuffix("/")
            if proxy == "environment" or not proxy.strip():
                break
            return validate({**profile, "proxy": proxy})
    raise ValueError("No HTTP proxy is configured in your desktop environment.")


def saml_url(p):
    url = f"https://{p['host']}:{p['port']}/remote/saml/start?redirect=1"
    return url + ("&realm=" + quote(p["realm"], safe="") if p.get("realm") else "")


def native_config(profile, *, runtime=False, file_descriptors=None):
    p = validate(profile)
    if p["auth"] == "system":
        raise ValueError("Export is only available for personal profiles.")
    lines = []
    if not runtime:
        # Round-trip non-native options as comments, never as root directives.
        for key in DESKTOP_FIELDS:
            if key in p:
                lines.append(f"# frontforti {key} = {p[key]}")
        if p["auth"] == "cookie":
            lines.append("# OpenFortiVPN requires --cookie-on-stdin on the command line.")
        elif p["auth"] in ("password", "identity") and not p.get("username"):
            lines.append("# Add --username on the OpenFortiVPN command line.")
        if "ifname" in p:
            lines.append("# Pass --ifname separately when using OpenFortiVPN.")
        if "proxy" in p:
            lines.append("# Configure https_proxy separately when using OpenFortiVPN.")
    for key, value in p.items():
        if key not in LOCAL:
            if runtime and key in FILES and value.startswith("/"):
                if file_descriptors is None or type(file_descriptors.get(key)) is not int:
                    raise ValueError("Missing certificate snapshot.")
                value = f"/proc/self/fd/{file_descriptors[key]}"
            if key == "use-syslog":
                continue
            if key == "cipher-list":
                value = value.removesuffix(":!aNULL:!eNULL:!EXPORT") + ":!aNULL:!eNULL:!EXPORT"
            values = value.split(",") if key == "trusted-cert" else [value]
            lines.extend(f"{key} = {v}" for v in values)
    if p["auth"] == "identity":
        lines.append("password =")
    if runtime:
        # A native parser that stops at an unknown option must never be
        # left with a usable gateway and only part of the security settings.
        lines.remove("host = " + p["host"])
        lines.append("host = " + p["host"])
    return "\n".join(lines) + "\n"


def administrator_draft(profile, peer="", plugin="", log=""):
    """Export-only options. The personal profile schema never accepts these."""
    p = validate(profile)
    if p["auth"] in ("password", "identity") and not p.get("username"):
        raise ValueError("Save the VPN username in the profile before preparing an administrator file.")
    if p.get("proxy") or p.get("ifname"):
        raise ValueError("Remove the desktop proxy and interface binding first. They are not native file options.")
    if any(p.get(k, "").startswith("/") and not p[k].startswith("/etc/") for k in FILES):
        raise ValueError("For an administrator draft, reference only administrator-managed PEM files in /etc.")
    if any(".." in p.get(k, "").split("/") for k in FILES):
        raise ValueError("Check certificate paths for parent directory references.")
    lines = ["# Review this file, all referenced paths and PPP settings before installation.",
             "# Use root ownership and mode 0600 in /etc/openfortivpn.",
             native_config(p).rstrip()]
    name = r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,126}"
    if peer:
        if not re.fullmatch(name, peer):
            raise ValueError("Enter just the peer file name under /etc/ppp/peers.")
        lines.append("pppd-call = " + peer)
    if plugin:
        if not re.fullmatch(rf"/usr/lib(?:64)?/pppd/(?:{name}/)?{name}\.so", plugin):
            raise ValueError("Choose a PPP plugin under /usr/lib/pppd or /usr/lib64/pppd.")
        lines.append("pppd-plugin = " + plugin)
    if log:
        if not re.fullmatch(name, log):
            raise ValueError("Use a short log name without path separators.")
        lines.append("pppd-log = /var/log/frontforti-" + log + ".log")
    return "\n".join(lines) + "\n"


def parse_lines(text):
    seen = set()
    for i, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, val = line.partition("=")
        if not sep or not re.fullmatch(r"[a-z0-9-]+", key.strip()):
            raise ValueError(f"Invalid configuration on line {i}.")
        key = key.strip()
        if key != "trusted-cert" and key in seen:
            raise ValueError(f"Duplicate configuration option on line {i}.")
        seen.add(key)
        yield key, val.strip()


def desktop_fields(text):
    """Read only known, non-secret metadata. Native clients ignore these comments."""
    fields = {}
    for line in text.split("\n"):
        match = re.fullmatch(r"# frontforti ([a-z-]+) = (.+)", line.strip())
        if match and match[1] in DESKTOP_FIELDS:
            if match[1] in fields:
                raise ValueError("Duplicate desktop setting.")
            fields[match[1]] = match[2]
    return fields


def import_config(text):
    """Drop secrets immediately, never offer to save imported credentials."""
    text = text.removeprefix("\ufeff")
    if "\0" in text:
        raise ValueError("Choose a text configuration without null bytes.")
    p, skipped = desktop_fields(text), set()
    method = p.pop("auth", "")
    if method and method not in AUTH.keys() - {"system"}:
        raise ValueError("Invalid sign-in method in this file.")
    empty_password = False
    cookie = False
    for key, val in parse_lines(text):
        if key == "password":
            empty_password = not val
        if key in SECRETS or key == "cookie-on-stdin":
            if (key == "cookie-on-stdin" and val.lower() in ("1", "true")) or (key == "cookie" and val):
                cookie = True
            skipped.add(key)
            continue
        if key in ("insecure-ssl", "seclevel-1") and val.lower() in ("0", "false"):
            continue
        if key in SYSTEM_ONLY:
            raise ValueError(f"{key} requires an administrator configuration under /etc/openfortivpn.")
        if key in LOCAL and key != "pinentry":
            raise ValueError("Unsupported configuration directive.")
        if key == "trusted-cert" and key in p:
            val = p[key] + "," + val
        if key == "cipher-list":
            val = val.removesuffix(":!aNULL:!eNULL:!EXPORT")
        if key in BOOLEANS:
            val = {"true": "1", "false": "0"}.get(val.lower(), val)
        if key in DESKTOP_FIELDS and key in p:
            raise ValueError("Conflicting desktop settings.")
        if key == "pinentry":
            val = val.removeprefix("/usr/bin/")
            if val not in CHOICES[key]:
                skipped.add(key)
                continue
        p[key] = val
    if cookie and "saml-login" in p:
        raise ValueError("Choose one sign-in method for this file.")
    if "saml-login" in p:
        p["auth"] = "saml"
    elif cookie or method == "cookie":
        p["auth"] = "cookie"
    elif empty_password:
        p["auth"] = "identity"
    elif not p.get("username") and "user-cert" in p and method != "password":
        p["auth"] = "cert"
    else:
        p["auth"] = "password"
    if method and p["auth"] != method:
        raise ValueError("The sign-in method conflicts with the configuration.")
    if p["auth"] in ("cookie", "saml"):
        p.pop("username", None)
    return validate(p), skipped


def review_import(text):
    profile, skipped = import_config(text)
    review = {key: profile.pop(key) for key in REVIEW_FIELDS if key in profile}
    return profile, skipped, review
