"""Unprivileged storage, certificate reads and configuration export."""

import base64
from dataclasses import dataclass, field
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets

from . import config, linux_security


class SettingsChanged(ValueError):
    """Another writer changed (or deleted) the file after it was loaded."""


class CertificateChanged(ValueError):
    """A personal CA bundle needs fresh approval."""


def read_regular(path, limit=config.MAX_FILE):
    # A configuration can also come from a D-Bus request. Only import a
    # regular file controlled by the signed-in user or the administrator.
    with linux_security.regular(path, owners={0, os.getuid()}) as (stream, _):
        return linux_security.read_limited(stream, limit)


def read_pem(key, path):
    with linux_security.regular(path, owners={0, os.getuid()}, private=key == "user-key") as (stream, info):
        data = linux_security.read_limited(stream, config.MAX_FILE)
        if b"PRIVATE KEY-----" in data and (info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("Limit the private key file to its owner.")
    if key == "ca-file" and b"PRIVATE KEY-----" in data:
        raise ValueError("Choose a CA bundle without private keys.")
    if key == "user-key":
        if b"PRIVATE KEY-----" not in data:
            raise ValueError("Choose a PEM private key.")
    elif b"-----BEGIN CERTIFICATE-----" not in data and b"-----BEGIN TRUSTED CERTIFICATE-----" not in data:
        raise ValueError("Choose a PEM certificate or CA bundle.")
    return data


def ca_digest(path):
    return hashlib.sha256(read_pem("ca-file", path)).hexdigest()


def request_bytes(profile):
    p = config.validate(profile)
    files = {}
    for key in config.FILES:
        if p.get(key, "").startswith("/"):
            data = read_pem(key, p[key])
            if key == "ca-file" and hashlib.sha256(data).hexdigest() != p.get("ca-sha256"):
                raise CertificateChanged()
            files[key] = base64.b64encode(data).decode("ascii")
    request = json.dumps({"protocol": config.PROTOCOL, "profile": p, "files": files}).encode()
    if len(request) + 1 > config.MAX_REQUEST:
        raise ValueError("Certificate files are too large.")
    return request + b"\n"


def _write_at(parent, name, data):
    tmp = ".frontforti-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=parent)
        except FileNotFoundError:
            pass
        raise


def private_write(path, data):
    """Export a new 0600 file in the chosen directory, never through a link."""
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _write_at(parent, path.name, data.encode())
    finally:
        os.close(parent)


def settings_path():
    root = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    if not root.is_absolute():
        root = Path.home() / ".config"
    return root / "frontforti" / "profiles.json"


def _snapshot(parent, name):
    try:
        with linux_security.regular(name, parent=parent, owners={os.getuid()}, private=True) as (stream, _):
            data = linux_security.read_limited(stream, config.MAX_FILE)
            return data, hashlib.sha256(data).digest()
    except FileNotFoundError:
        return None, None


@dataclass
class Settings:
    path: Path = field(default_factory=settings_path)
    profiles: list = field(default_factory=list)
    selected: int = 0
    theme: str = "Light"
    revision: bytes | None = field(default=None, compare=False, repr=False)

    @property
    def current(self):
        return self.profiles[self.selected] if self.profiles else None

    def checked(self):
        if (not isinstance(self.profiles, list) or self.theme not in config.THEMES
                or type(self.selected) is not int or not 0 <= self.selected < max(1, len(self.profiles))):
            raise ValueError("Invalid saved settings.")
        self.profiles = [config.validate(p) for p in self.profiles]
        return self

    def load(self):
        try:
            with linux_security.directory(self.path.parent, private=True) as parent:
                raw, revision = _snapshot(parent, self.path.name)
        except FileNotFoundError:
            raw = None
        if raw is None:
            if self.revision is not None:
                raise SettingsChanged()
            return Settings(self.path)
        data = config.parse_json(raw)
        if not isinstance(data, dict) or data.keys() != {"profiles", "selected", "theme"}:
            raise ValueError("Unknown settings format.")
        return Settings(self.path, revision=revision, **data).checked()

    def save(self):
        self.checked()
        directory = self.path.parent
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = (json.dumps(dict(profiles=self.profiles, selected=self.selected, theme=self.theme),
                           indent=2, ensure_ascii=False) + "\n").encode()
        if len(data) > config.MAX_FILE:
            raise ValueError("Saved settings are too large.")
        with linux_security.directory(directory, private=True) as parent:
            # All FrontForti writers lock the same directory, even after rename.
            fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _snapshot(parent, self.path.name)[1] != self.revision:
                raise SettingsChanged()
            _write_at(parent, self.path.name, data)
            self.revision = hashlib.sha256(data).digest()
