"""Source tree version. The installed package contains just the resolved value."""

from pathlib import Path
import subprocess

OPENFORTIVPN_BASE = "1.24.2"
ARCHIVE_REVISION = 5  # Update for tagged source archives without Git history.


def source_version():
    root = Path(__file__).resolve().parent.parent
    if not (root / ".git").exists():
        return f"{OPENFORTIVPN_BASE}-{ARCHIVE_REVISION}"

    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args], text=True,
                                       stderr=subprocess.DEVNULL).strip()

    # A partial checkout can still run the UI, but must never stamp a package
    # with a misleading commit count.
    try:
        if git("rev-parse", "--is-shallow-repository") == "true":
            return None
        count = int(git("rev-list", "--count", "HEAD"))
    except (OSError, subprocess.CalledProcessError):
        return None
    return f"{OPENFORTIVPN_BASE}-{count}"


__version__ = source_version() or "unknown"

if __name__ == "__main__":
    if __version__ == "unknown":
        raise SystemExit("Cannot determine the commit count. Use a full clone with Git available.")
    print(__version__)
