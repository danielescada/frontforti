# FrontForti

[Português](README.md) · **English** · [User guide](docs/guide.md) · [MIT license](LICENSE)

FrontForti is a graphical interface for [OpenFortiVPN](https://github.com/adrienverge/openfortivpn) on Linux. Pick a profile, click **Connect** and check the connection from the window or system tray. OpenFortiVPN establishes the tunnel and applies the network settings.

<p align="center">
  <img src="docs/screenshots/idle.png" width="32%" alt="Profile ready to connect in Light mode">
  <img src="docs/screenshots/push.png" width="32%" alt="Waiting for FortiToken Mobile approval in Dark mode">
  <img src="docs/screenshots/up.png" width="32%" alt="Connected VPN with elapsed time in OLED mode">
</p>

*The actual app in Light, Dark and OLED modes, using a demo profile and simulated connection states.*

## Install on Arch Linux

With Git, `base-devel` and OpenFortiVPN 1.24.2 or later available, run these commands as your regular user. The package builder will ask for permission to install dependencies and the package.

```sh
git clone https://github.com/danielescada/frontforti.git
cd frontforti
makepkg -si
frontforti
```

For other distributions, see [manual installation](docs/guide.md#manual-installation). Start the app as your regular user. The system asks for authorization separately when setting up the VPN.

## First connection

1. Click **Add profile** or use **Import configuration** to open an OpenFortiVPN file.
2. Enter the **Gateway** address from your IT team without `https://`. Check **Port** and **Sign-in method**. Leave **Username** blank to enter it each time.
3. Click **Save profile**, then **Connect**. If your organization uses FortiToken Mobile, approve the request you started or enter the one-time code when prompted.
4. Close the window to keep the VPN running in the background. Use the tray or launch the app again. **Disconnect** ends the connection and **Ctrl+Q** quits the app.

If you see **Review certificate**, verify the entire SHA-256 fingerprint with IT over a separate channel before trusting it. [Learn how to check and remove an exception](docs/guide.md#certificates).

## Find a setting

| I want to… | Where to go |
| --- | --- |
| Sign in with a browser or certificate | **Edit profile → Connection → Sign-in method** |
| Change routing, DNS or proxy settings | **Edit profile → Network** |
| Find out why an internal site won't open | **Ctrl+L** for activity and the [troubleshooting guide](docs/guide.md#troubleshooting) |
| Change the theme | **Appearance** at the bottom of the window |

## Version and license

The version follows `OpenFortiVPN-commits`. **1.24.2-7** uses [OpenFortiVPN 1.24.2](https://github.com/adrienverge/openfortivpn/tree/v1.24.2) as its baseline and corresponds to the seventh FrontForti commit. See [coverage and security limits](docs/guide.md#compatibility). Run `frontforti --version` to check your installed version.

FrontForti is an independent project under the [MIT license](LICENSE). OpenFortiVPN is installed separately and retains its own license.
