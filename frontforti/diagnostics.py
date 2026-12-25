"""Local, read-only diagnostics. Do not query internal hosts or show their addresses."""

import os

from . import __version__, bridge, config
from .session import MESSAGES


def installed(*paths):
    return "available" if any(os.access(p, os.X_OK) for p in paths) else "missing"


def report(info, profile, session):
    lines = [f"FrontForti {__version__}  ·  OpenFortiVPN {info.version}",
             f"System helper    {installed(bridge.HELPER)}",
             f"pkexec    {installed('/usr/bin/pkexec')}",
             f"pppd    {installed('/usr/bin/pppd', '/usr/sbin/pppd')}",
             f"resolvconf    {installed('/usr/bin/resolvconf', '/usr/sbin/resolvconf')}"]
    options = profile or {}
    if problem := info.problem(options):
        lines.extend(["", MESSAGES[problem]])
    if info.flags:
        lines.extend(["", f"Client options    {len(info.flags)} advertised"])
        for name, flag in (("SAML", "saml-login"), ("Manual token", "no-ftm-push"),
                           ("Certificate login", "user-cert"), ("Cookie input", "cookie-on-stdin"),
                           ("DNS via resolvconf", "use-resolvconf"), ("PPP plugin", "pppd-plugin")):
            lines.append(f"{name}    " + ("yes" if flag in info.flags else "not advertised"))
        missing = info.missing(options)
        if missing:
            lines.append("Required but unavailable    " + ", ".join("--" + f for f in missing))

    if options.get("auth") == "system":
        lines.extend(["", "Administrator settings are checked by the system helper."])
    elif profile:
        dns = options.get("set-dns", "1") == "1"
        peer = options.get("pppd-use-peerdns") == "1"
        routes = options.get("set-routes", "1") == "1"
        lines.extend(["", "Requested network settings",
                      "Routes    " + ("VPN" if routes else "unchanged"),
                      "DNS    " + (" + ".join(k for k, v in (("VPN", dns), ("pppd", peer)) if v)
                                   or "unchanged")])
        if dns and peer:
            lines.append("Two services may change DNS. Confirm the intended resolver with IT.")
        if not routes and options.get("half-internet-routes") == "1":
            lines.append("The two /1 routes require VPN route setup.")
        if "pinentry" in options and options["pinentry"] in config.CHOICES["pinentry"]:
            lines.append("Secret entry    " + installed("/usr/bin/" + options["pinentry"]))
    lines.extend(["", "Connection", MESSAGES[session.state]])
    if session.issue:
        lines.append(session.issue)
    lines.extend(["", "Local checks only. An open tunnel does not confirm access to internal services."])
    return "\n".join(lines)
