# FrontForti user guide

[Home](../README.en.md) · [Português](guia.md)

## Manual installation

On Arch Linux, follow the [makepkg instructions](../README.en.md#install-on-arch-linux). On other distributions, install Git, GNU Make, Python 3.10 or later, PySide6 with Qt SVG and Qt DBus, OpenFortiVPN 1.24.2 or later, PPP (`pppd`) and polkit with `pkexec` and a graphical authentication agent. The `pinentry` program is optional.

Use an up-to-date OpenFortiVPN package from your distribution. The baseline indicates compatibility. You can keep a newer version installed.

Review the files before installing the privileged helper. From the project directory, run the following commands.

```sh
make test
sudo make VERSION="$(make version)" install
frontforti
```

The suite uses an offscreen window and a simulated client. Run `make test-loopback` to exercise the real client against a demo server in an isolated network. This needs user and network namespaces, iproute2 and OpenSSL. Installation places the app, helper and polkit policy under `/usr`. To remove a manual installation, run `sudo make uninstall` from the same directory. Your personal profiles remain in place.

## Terminal

```sh
frontforti --list-profiles
frontforti --connect "Example VPN"
frontforti --status
frontforti --disconnect
frontforti --minimized
frontforti --config vpn.conf
```

Use an exact, unique profile name. `--connect` requests a connection in your desktop session and can be combined with `--minimized`. Requests reach a running instance over D-Bus. Otherwise the process stays open for the lifetime of the app. Use `--status` to check the result. The `warning` state indicates an open tunnel with warnings.

`--config` opens a review for a single connection. The original file and saved profiles stay unchanged. The interface prompts for passwords, cookies and codes. Choose **Import configuration** to save a profile permanently.

## Profiles and sign-in

<p align="center"><img src="screenshots/profile.png" width="500" alt="Add profile form showing the gateway, port, sign-in method and FortiToken Mobile settings"></p>

Press **Ctrl+N** to add a profile. While disconnected, click the pencil to edit the current profile or the arrow next to its name to switch profiles.

| Connection setting | How to use it |
| --- | --- |
| **Gateway**, **Port** and **Realm** | Enter the address and port separately. Fill in the realm only if your IT team provides one. |
| **Username and password** | Enter your VPN password when connecting. The separate polkit prompt authorizes network changes on Linux. |
| **FortiToken Mobile** | Select **Push when available** for a notification or **Use one-time code** to enter a code from the app. Availability depends on the gateway. |
| **Browser sign-in (SAML)** | Finish signing in through your default browser. The local callback port defaults to 8020. |
| **Client certificate or smart card** | In **Security**, choose the certificate and PEM key or enter a supported PKCS#11 identifier. |
| **Administrator configuration** | Enter just the name of the file managed by IT in `/etc/openfortivpn/`. Review the destination and warnings before continuing. |

Under **FortiToken Mobile**, **Enter code before connecting** asks for the code after system authorization. The helper waits up to 60 seconds for the first valid challenge before discarding the code. The app asks again if necessary. Only the preference is stored in the profile.

**Security** accepts PKCS#11 token, object, library and slot selectors. Availability depends on the installed provider. External modules, URI queries and PIN sources are rejected. **Secret entry** can use a system-installed graphical pinentry.

## Certificates

If verification fails, open **Review certificate**. The dialog shows the profile, gateway and rejected certificate fingerprint when OpenFortiVPN provides it.

<p align="center"><img src="screenshots/certificate.png" width="465" alt="SHA-256 fingerprint review with the trust button disabled until confirmation"></p>

1. Ask IT for the SHA-256 fingerprint over an independent channel. Check the gateway and all 64 digits. You can paste the value from IT into the comparison field.
2. If the values differ or you are unsure, click **Cancel**. If IT confirms the certificate and approves the exception, tick the verification box, click **Trust for this profile** and reconnect.
3. The exception accepts that certificate even if its name, issuer or dates fail validation. To revoke it, open **Edit profile → Security → Trusted SHA-256 → Manage**, remove the entry and save the profile. Adding a new fingerprint keeps the previous entries.

## Troubleshooting

Open **Ctrl+L → Diagnostics** to check the version, advertised client features, local components and requested DNS and route settings. These checks are local. Before connecting, FrontForti requires client version 1.24.2 or later and checks for required options. The helper checks administrator profiles.

Select **Trace (filtered)** under **Advanced → Activity detail** before connecting for more DNS and routing events. The activity window filters events already collected. Quiet mode preserves warnings. All levels exclude packet dumps and raw client output.

**The VPN is connected, but an internal site won't open.** Press **Ctrl+L** to open **Connection activity** and check for DNS or routing warnings. Under **Edit profile → Network**, review **Set VPN routes** and **Apply VPN DNS servers** with IT. Save and reconnect after a change. **Connected** confirms that the tunnel opened. Access to a service also depends on routes, DNS and server permissions.

**The authorization prompt is missing.** Check your desktop polkit agent. Press **Ctrl+L** to see if the helper is installed. The command `make run` opens the local interface. A VPN connection uses the system helper.

**The window disappeared.** On KDE Plasma, GNOME, Cinnamon or COSMIC, use the tray if available. Without a tray, launch FrontForti again from the app menu to restore the window via D-Bus. If your session also lacks that feature, the window stays minimized.

## Privacy

Profiles live in `~/.config/frontforti/profiles.json` or `$XDG_CONFIG_HOME/frontforti/profiles.json`. Permissions are `0700` for the directory and `0600` for the file. A personal profile can contain a username, host and local paths. The app requests passwords, one-time codes and cookies during sign-in.

Exports store desktop options in `# frontforti` comments. To use a cookie profile with the native client, pass `--cookie-on-stdin` on the command line. **Review omitted settings** lets you selectively restore the proxy, interface, pinentry and filtered syslog.

Importing drops secrets and asks you to select keys, certificates and trust exceptions again. Review exported files before sharing them. Quitting clears the activity window. Sending filtered events to syslog is a separate option.

## Compatibility

The [option check](../tests/test_compatibility.py) targets the Linux build of OpenFortiVPN 1.24.2 with pppd and resolvconf. Its 41 advertised long options are handled as follows.

| Options | How to use them |
| --- | --- |
| 23 connection, network, TLS and PPP settings | Use the profile editor. FrontForti passes the network interface separately with `--ifname`. |
| 3 shortcuts for disabling routes and DNS | Clear **Set VPN routes**, **Apply VPN DNS servers** or **Let pppd request peer DNS**. |
| 5 credential options | Passwords, codes, key passphrases and cookies travel over private channels. Both cookie options use the client's standard input. |
| 5 desktop functions | Configuration, help, version, pinentry and syslog have their own controls. Detailed output stays filtered even in **Trace** mode. |
| 5 administrator options | `pppd-call`, `pppd-plugin`, `pppd-log`, `insecure-ssl` and `seclevel-1` require an administrator-controlled file and review of any risks. |

Import regular files owned by you or root without group or other write access. If your saved profile changes during authorization or while you enter a password, the attempt stops. Reopen the app and review the profile before trying again.

To repeat the check, run `make test-client` with the reference version. It checks the option list and parses two configurations with the gateway omitted. Run `make test-commands` for private D-Bus integration and `make test-stage` for the helper in Bubblewrap. Set `CLIENT=/path/to/openfortivpn` for `test-client` and `test-loopback` to choose another binary. The simulation stops before PPP. Verify the tunnel, routes, DNS and authentication device in your environment.

## Versioning

Run `make version` in a full clone. The suffix comes from `git rev-list --count HEAD`, including merge commits. The baseline is in `frontforti/__init__.py`. Before tagging a release, keep `ARCHIVE_REVISION` equal to the expected commit count at the tag so source copies without `.git` produce the same package. Use the exact version as the tag, without a prefix.
