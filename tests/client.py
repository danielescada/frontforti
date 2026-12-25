#!/usr/bin/python3 -IS
"""Scripted OpenFortiVPN stand-in with no network access."""
import os
import signal
import sys
import time

args = sys.argv[1:]
if args == ["--version"]:
    print("1.24.2")
    sys.exit(0)
if args == ["--help"]:
    print("Options:")
    for name in ("config username password realm otp otp-delay otp-prompt no-ftm-push cookie-on-stdin "
                 "saml-login user-cert user-key trusted-cert ca-file min-tls pppd-call pppd-log "
                 "pppd-use-peerdns set-routes set-dns half-internet-routes persistent").split():
        print("  --" + name)
    sys.exit(0)
assert all(secret not in " ".join(args) for secret in ("fixture-secret", "fixture-cookie", "420000"))
assert set(os.environ) <= {"HOME", "LANG", "LC_CTYPE", "PATH", "https_proxy"}
with open(args[args.index("-c") + 1]) as f:
    cfg = dict(line.strip().split(" = ", 1) for line in f)
assert "password" not in cfg and "otp" not in cfg
host = cfg["host"]
if host == "invalid-config.example":
    print("WARN:   Bad min-tls in configuration file: invalid.", flush=True)
if "--cookie-on-stdin" in args:
    assert os.read(0, 4096) == b"fixture-cookie"
elif "saml-login" in cfg:
    print("INFO:   Listening for SAML login on port 8020", flush=True)
    print("INFO:   Authenticate at 'https://never-open.invalid/'", flush=True)
elif "username" in cfg:
    print("VPN account pass", end="", flush=True)
    time.sleep(.02)
    assert input("word: ") == "fixture-secret"
if host == "reject.example" and cfg.get("trusted-cert") != "f" * 64:
    print("ERROR:  Gateway certificate validation failed")
    print("ERROR:      --trusted-cert " + "f" * 64)
    sys.exit(1)
if host == "malformed.example":
    print("ERROR:  Gateway certificate validation failed")
    print("ERROR:      --trusted-cert trunc")
    print("ERROR:      --trusted-cert " + "a" * 64)
    sys.exit(1)
print("INFO:   Connected to gateway.", flush=True)
print("WARN:   Unexpected message with fixture-secret, fixture-cookie")
if cfg.get("no-ftm-push") == "1":
    assert input("Two-factor authentication token: ") == "420000"
if host == "drop.example":
    sys.exit(1)
print("INFO:   Authenticated.")
print("INFO:   Remote gateway has allocated a VPN.")
print("INFO:   Interface ppp0 is UP.")
if host == "routes.example":
    print("WARN:   Adding route table is incomplete. Please check route table.")
def disconnect(*_):
    if host == "cleanup.example":
        # Simulate a chatty native process while restoring network settings.
        print("INFO:   Restoring routes...\n" * 4096)
        print("WARN:   Could not restore default route (fixture).")
    sys.exit(0)


signal.signal(signal.SIGINT, disconnect)
print("INFO:   Tunnel is up and running.", flush=True)
time.sleep(15)
sys.exit(1)
