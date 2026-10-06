# Wi-Fi STA Monitor

A Windows desktop and command-line tool for monitoring a Wi-Fi station (STA), inspecting nearby access points, and measuring connection and reconnection times.

The desktop interface uses Traditional Chinese labels. This README is in English.

## Features

- View the connected SSID, access point BSSID, local adapter MAC, IPv4 addresses, channel, wireless standard, and transmit/receive link rates.
- Monitor RSSI in dBm, signal quality, and a rolling 60-second signal chart.
- Switch between wireless adapters, including adapters with long names.
- Scan nearby access points, filter by SSID keywords, and sort results by column.
- Double-click a scan result to populate the target BSSID and select a matching saved profile when available.
- Connect using a saved profile, optionally target a BSSID, reconnect, or wait for an IPv4 address.
- Review same-SSID reconnection intervals and export them as CSV.
- Resize the window and drag the teal divider to adjust panel heights. Window geometry, divider position, and scan filters are saved locally.
- Use a compact, single-row connection toolbar with horizontal scrolling in narrow windows.

## Requirements

- Windows with a working Wi-Fi adapter and the WLAN AutoConfig service available.
- Python 3.10 or newer, with Tkinter installed.
- A saved Windows Wi-Fi profile for networks you want to connect to.

The application uses the Python standard library and Windows WLAN APIs. No third-party Python packages are required to run from source. PyInstaller is only needed to build an executable.

**Platform scope:** Windows is the supported target for this version. Linux and macOS backend code exists, but the module currently imports Windows-only `ctypes` APIs at startup. Non-Windows execution needs additional compatibility work and validation.

## Quick start

```powershell
git clone https://github.com/Poloman3657-Tommy/wifi-sta-monitor.git
cd wifi-sta-monitor
python wifi_sta_gui.py
```

Alternatively, launch the same interface through the main module:

```powershell
python wifi_sta_monitor.py
```

If your Windows installation uses the Python Launcher, replace `python` with `py`.

## Desktop usage

1. Select a wireless adapter. Long names can be scrolled horizontally in the dropdown; an overflowing selected name is also shown as wrapped text below the field.
2. Review connection details and the live signal chart. Choose an update interval, pause monitoring, or refresh immediately.
3. Select a saved Wi-Fi profile in the connection toolbar. Leave the optional BSSID field blank to let Windows choose the access point.
4. Use **Connect**, **Disconnect**, or **Scan networks**. The reconnect option disconnects before connecting again; the IPv4 option waits for a non-APIPA IPv4 address.
5. Filter scan results using comma-separated keywords. Matching is case-insensitive. Click a column heading to change the sort order.
6. Open the reconnection history tab to review gaps and export a CSV report.

Connect and reconnect actions can change the computer's active Wi-Fi connection. The application uses existing system profiles; it does not ask for, read, or store Wi-Fi passwords.

## Command-line examples

Show available options:

```powershell
python wifi_sta_monitor.py --help
```

Read the current connection once, continuously, or as JSON:

```powershell
python wifi_sta_monitor.py --once
python wifi_sta_monitor.py --watch 1
python wifi_sta_monitor.py --once --json
```

Choose an adapter, list saved profiles, or scan nearby access points:

```powershell
python wifi_sta_monitor.py --interface "Wi-Fi" --once
python wifi_sta_monitor.py --profiles
python wifi_sta_monitor.py --scan --json
```

Connect with an existing profile, optionally targeting an access point:

```powershell
python wifi_sta_monitor.py --connect "My Wi-Fi Profile"
python wifi_sta_monitor.py --connect "My Wi-Fi Profile" --bssid AA:BB:CC:DD:EE:FF
python wifi_sta_monitor.py --connect "My Wi-Fi Profile" --reconnect --wait-ip --timeout 30
```

Export reconnection intervals from Windows event history:

```powershell
python wifi_sta_monitor.py --report reconnect-history.csv
```

## Understanding the measurements

| Measurement | Meaning |
| --- | --- |
| Connection time | Time between connection start and completion in WLAN event history. |
| Association time | Time spent associating with an access point, when event data is available. |
| Connected duration | Time elapsed since connection completion, or the duration of a completed session. |
| Connected at | Timestamp at which the connection completed. |
| Reconnection gap | Time from a disconnect to the next successful connection to the same SSID. |
| Program timing | Time measured around a connection operation initiated by the application. |
| IPv4 timing | Time measured while waiting for a usable IPv4 address. |

Windows event history and live WLAN notifications provide different timing sources. Millisecond display precision does not guarantee millisecond measurement accuracy. Missing history or driver data can leave fields unavailable.

RSSI and signal quality are reported by the adapter/driver or derived when needed. Transmit/receive rates are link rates, not measured application throughput. The current BSSID comes from the active connection; it is not recovered from historical connection events.

## Local preferences

Preferences are stored in `%LOCALAPPDATA%\wifi-sta-monitor` on Windows:

- `scan-names.txt`: saved scan filter keywords.
- `window.txt`: window geometry and divider position.

If `LOCALAPPDATA` is unavailable, the application uses a `wifi-sta-monitor` directory under the user's home directory. CSV reports are written to the location selected by the user.

## Build a Windows executable

From the repository directory:

```powershell
python -m pip install pyinstaller
python -m PyInstaller --clean --noconfirm STA-WiFi-Monitor.spec
```

The supplied spec builds the graphical application as `dist\STA-WiFi-Monitor.exe`, without a console window. Build outputs and Python bytecode are excluded from Git.

## Project layout

| File | Purpose |
| --- | --- |
| `wifi_sta_monitor.py` | WLAN API integration, connection/session data, reconnection tracking, reporting, and CLI. |
| `wifi_sta_gui.py` | Tkinter interface, live chart, adapter selection, scan results, and connection controls. |
| `STA-WiFi-Monitor.spec` | PyInstaller configuration for the graphical executable. |

## Validation

Check syntax and CLI startup on Windows:

```powershell
python -m py_compile wifi_sta_monitor.py wifi_sta_gui.py
python wifi_sta_monitor.py --help
python -m unittest discover -s tests
```

For a functional check, launch the GUI and verify adapter selection, long names, panel resizing, scan filtering/sorting, and report export. Test connect, disconnect, and reconnect on a network where interrupting Wi-Fi is acceptable. Hardware behavior and timing depend on the adapter, driver, and available event history.
