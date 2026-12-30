# Nautilus Telemetry — Manual

![Dashboard](screenshots/dashboard.png)

The dashboard in action on a live deployment (identifying data redacted).

Nautilus is a self-hosted marine telemetry system for sailboats. It collects data
from onboard BLE sensors and the internal GPS through a MikroTik KNOT router
(typically connected via WireGuard) and serves everything on a real-time web
dashboard, packaged as a single Docker container.

A single codebase serves any number of boats: everything boat-specific is passed
through environment variables, with no per-boat code changes.

## 1. Architecture

```
BM6 battery monitor ──┐                        ┌──> BLE advertisement poll (60 s)
                      │                        │
MPPT solar charger ───┼─ BLE ─> MikroTik KNOT ──┼──> BM6 GATT connection (120 s)
                      │        REST API         └──> GPS monitor (120 s)
Internal GPS ─────────┘
                              │
                              v
                 nautilus-telemetry container (Flask :8080)
                              │
                              v
              dashboard (5 s auto-refresh) + /api/data JSON
```

Besides the web server, the app runs background threads:

| Thread | Interval | Purpose |
|---|---|---|
| poll_loop | 60 s | Reads `peripheral-devices` from the KNOT (only `persist=true` entries) and LTE monitor (RSRP/RSRQ/SINR) |
| gatt_loop | 120 s | Persistent GATT connection to the BM6 for real voltage/temperature/SoC/state |
| gps_loop | 120 s | Reads `/rest/system/gps/monitor` from the KNOT (blocking call, ~15–20 s) |
| bl917_loop (optional) | 300 s | Fetches BL917 MPPT data from the ZhiJinPower cloud via websocket |

## 2. Supported devices

### 2.1 Leagend BM6 battery monitor

The BM6 broadcasts two kinds of BLE advertisements, **neither of which contains
the real voltage**:

- **iBeacon** (Apple 0x004C): static identification only. The `major` field is a
  static ID, NOT the voltage — the "major/100 = V" formula from the original
  specification is wrong.
- **AES-128-CBC encrypted frame** (service data 0xFFF0, key
  `leagend\xff\xfe0100009`, null IV — see JeffWDH/bm6-battery-monitor):
  contains temperature and SoC, but the advertised values are unreliable
  (~15 °C off vs. the GATT reading).

**The reliable path is GATT** (RouterOS >= 7.12 supports the central role on
the KNOT):

1. `POST /rest/iot/bluetooth/connections/connect` with `pdev` = peripheral `.id`
2. `POST .../subscribe` on characteristic `fff4` (notify)
3. `POST .../write` on `fff3` with `data-hex` = `697ea0b5d54cf024e794772355554114`
   (AES-encrypted `d15507` command, constant)
4. `GET .../async-data` → encrypted notifications; decrypt and parse frame
   `d15507`:
   - byte 3: temperature sign (1 = negative), byte 4: temperature °C
   - byte 5: state (0=OK, 1=low voltage, 2=charging)
   - byte 6: SoC %
   - bytes 7–8: voltage big-endian / 100

The GATT connection is persistent: the BM6 keeps notifying while connected. The
app reuses the connection and re-issues the command each cycle (idempotent).
GATT values always take precedence and are never overwritten by ADV data.

When a second BM6 is configured via `BM6_MOTORE_MAC` (e.g. an engine starter
battery), `fetch_bm6_gatt()` staggers BLE central operations across the two
peripherals, shares a single `/connections/async-data` read, and filters `fff4`
notifications strictly by `pdev` so the two sensors never mix readings. Its
state is exposed as `bm6_motore` in `/api/data` and rendered in a dedicated
dashboard card (`BM6_MOTORE_LABEL`, default `BM6-<BOAT_NAME>VOLVO`; hidden when
`BM6_MOTORE_MAC` is empty). `BM6_MOTORE_BATTERY_TYPE` defaults to empty so a
lead-acid/AGM starter battery keeps its native sensor SoC even when the house
bank uses `BM6_BATTERY_TYPE=lifepo4`.

Note: the BM6 temperature measures the internal chip, not ambient air. The
dashboard labels it "CPU temperature".

### 2.2 Power Queen / Lumiax BT-PQCC2430 MPPT charger

- The advertisement only carries MAC, name and UART service 0xFFE0: no
  Modbus data via ADV.
- Modbus RTU registers (map from solarlife-mppt-ble-client: V_pv 0x304E,
  V_bat 0x3046, I_bat 0x3047, SoC 0x3045, powers, energies…) travel on GATT
  service `ffe0`, characteristics `ffe1` (read/write/notify) and `ffe2`
  (write-no-response), device-id 0xFE, function code 0x04, CRC16 Modbus.
- **Known limitation**: RouterOS `connections/write` only does
  write-with-response, but `ffe2` accepts write-without-response only, so the
  Modbus command never leaves. The MPPT card shows presence/RSSI with a
  technical note. Unlocking the registers requires a script on the KNOT
  itself or an external BLE proxy (ESP32/ESPHome).

### 2.3 BL917 MPPT (optional)

Data lives on the ZhiJinPower cloud (`ws://device.gz529.com/`) and is read via
websocket using only the MAC. Enable with `BL917_ENABLED=1`. If the controller
was never registered through the vendor app, the cloud returns empty data.

### 2.4 Victron SmartSolar MPPT (optional)

Data comes from encrypted "Instant Readout" advertisements (manufacturer data
0x02E1, AES-128-CTR with a per-device key readable in VictronConnect → Product
Info → Instant Readout Details). Enable by setting `VICTRON_MAC` or
`VICTRON_SERIAL`.

### 2.5 KNOT GPS

`POST /rest/system/gps/monitor` with `{"once": "true"}` → latitude/longitude in
decimal degrees, speed, course, satellites, altitude. The call is **blocking**
(it waits for the fix): do not call it in parallel with the poll loop and use
a timeout >= 75 s.

## 3. Configuration

All configuration is via environment variables (see `.env.example`):

| Variable | Required | Purpose |
|---|---|---|
| `KNOT_HOST` | yes | KNOT address (e.g. its WireGuard IP) |
| `KNOT_USER` / `KNOT_PASS` | yes | KNOT REST API Basic Auth credentials |
| `BM6_MAC` / `MPPT_MAC` | yes | MAC addresses of the BLE sensors |
| `BM6_BATTERY_TYPE` | no | Battery chemistry for the rest-voltage SoC estimate (`lifepo4`, `agm`, `fla`). When set, the dashboard shows the voltage-derived estimate instead of the BM6 firmware SoC (calibrated for lead-acid, meaningless on LiFePO4) |
| `BM6_TEMP_OFFSET` | no | Degrees Celsius added to the BM6 chip temperature (the chip self-heats above ambient). Example: `-18` for a chip reading 38 deg C when ambient is 20 deg C. Default `0` = no correction |
| `BM6_MOTORE_MAC` | no | Optional second BM6 MAC (e.g. engine starter battery); hidden when unset |
| `BM6_MOTORE_LABEL` | no | Optional title for the second BM6 card (default `BM6-<BOAT_NAME>VOLVO`) |
| `BM6_MOTORE_BATTERY_TYPE` | no | Optional chemistry curve for the second BM6 (default empty = native sensor SoC) |
| `BM6_MOTORE_TEMP_OFFSET` | no | Temperature offset in °C for the second BM6 (default `0`) |
| `BOAT_NAME` | no | Boat name shown in the dashboard (default "Nautilus") |
| `URL_PREFIX_ALIAS` | no | Alternative URL prefix for the dashboard (default `/nautilus`) |
| `INTERNAL_TOKEN` | no | Shared token for the position-history backend APIs |
| `CONTICINI_BASE` | no | Base URL of the external position-history backend |
| `BL917_ENABLED` | no | `1` to enable the BL917 cloud thread |
| `BL917_MAC` / `BL917_WS` | no | BL917 MAC / cloud websocket URL |
| `BL917_TEMP_OFFSET` | no | Temperature correction in °C (default 0) |
| `VICTRON_MAC` / `VICTRON_SERIAL` | no | Victron MPPT identifiers |
| `VICTRON_ADV_KEY` | no | Victron Instant Readout AES key |
| `STATIONARY_SPEED_KN` | no | Below this speed the boat counts as stationary (default 0.5 kn) |
| `GPS_STATIONARY_INTERVAL` | no | Seconds between GPS polls while stationary (default 600) |
| `SOLAR_DB` | no | SQLite file for solar power samples (default `data/nautilus.db`) |
| `VICTRON_PUK` | no | Victron PUK (for key derivation) |
| `DATA_BUDGET_MB` | no | Monthly SIM data budget in MB for the usage card (default 1000) |
| `DATA_USAGE_POLL_SECONDS` | no | WireGuard counter sampling interval (default 600 s) |

### BLE device selection and KNOT management (Settings page)

The Settings page lists **all BLE devices seen by the KNOT** (not only the
persistent ones). Selecting a subset and saving changes the main poll: with
an active selection the app fetches only those devices with per-device REST
GETs (`/rest/iot/bluetooth/peripheral-devices/<id>`, ~70% less tunnel traffic
for the BLE poll). The device `.id`s are cached and re-discovered every 10
minutes (they change after a KNOT reboot). "Clear selection" restores the
default behaviour (full scan, persistent devices only). The listing endpoint
is `GET /api/ble/devices` (sorted by RSSI, strongest first, with the saved
notes); the selection and notes are saved via `POST /api/settings`
with `{"BLE_DEVICES": ["MAC", ...]}` and `{"BLE_NOTES": {"MAC": "text"}}`
(or `null` to clear). Notes are stored app-side and are separate from the
KNOT device name.

Each row also provides **Save name** and **Make persistent** / **Remove
persistence** controls (v1.36.11). These update the KNOT immediately through
`POST /api/ble/devices/<mac>` with `{"name": "New name"}` or
`{"persist": true|false}`; the REST user needs RouterOS write permission.
Removing persistence can make a device disappear from the list when it is no
longer seen. Renaming the configured BM6 also invalidates its cached GATT
name, so the next GATT cycle discovers the new name automatically.

**Save selection** applies only to the polling checkboxes and app-side notes.
The KNOT name and persistence buttons work independently and take effect
immediately; they do not change which devices are selected for polling.

### Persistent settings (v1.17.0)

Every value saved in the Settings page — polling intervals, GPS/GATT
overrides, night window, forecast days and the BLE device selection — is
written to `data/runtime_settings.json` (in the mounted `./data` volume,
next to the SQLite history) and reloaded at startup, so **settings survive a
container restart and an image rebuild**. "Reset all" in the Settings page
clears every override (including the BLE selection) and restores the `.env`
values.

### Knot status card (v1.19.0)

The dashboard shows a **Knot status** card with the age of the WireGuard
tunnel's last handshake (green "tunnel up" while under
`KNOT_TUNNEL_STALE_S`, default 180 s, otherwise a red "TUNNEL DOWN" alarm),
the KNOT's uptime, the relay endpoint and the tunnel's rx/tx byte counters.
When the KNOT itself is unreachable the card says so explicitly. This pairs
with the KNOT-side watchdog script (ping CHR → LTE reset → reboot): the card
tells you from shore whether the watchdog should be reacting.

### SIM usage report tool

`tools/nautilus-usage-report.py` (run on the telemetry LXC, needs docker
access to the two containers) compares the SIM data usage before and
after the 2026-10-06 cadence changes: per-day rx/tx table, daily
averages, saving percentage and monthly projection against the 1000 MB
budget. Output goes to stdout and to
`/root/DOC-Hermes/nautilus-usage-report.md`. Days without KNOT
connectivity have no rows (the WireGuard counters live on the KNOT).

### Light / dark theme (v1.36.8)

Every page (dashboard, stats, settings, track, KNOT logs) carries a
sun/moon toggle in the header. The choice is stored in the browser
(localStorage key `nautilus-theme`) and defaults to dark. The
structural colors (page/card backgrounds, borders, text tones, chip
idle background, log row warning/error backgrounds) are CSS variables
(`--bg`, `--card`, `--border`, `--text`, `--text-strong`, `--text-dim`,
`--text-muted`, `--chip-idle-bg`, `--row-border`, `--warn-bg`,
`--err-bg`) overridden by `html[data-theme="light"]`. Chart colors
generated in JS (SVG strokes) stay the same in both themes; the accent
color (#38bdf8) is shared.

### Poll on demand (v1.36.6)

The dashboard header gains a **Poll KNOT now** button (POST
`/api/poll/now`): it forces one full polling cycle (BLE devices,
solar/load samples, LTE, tunnel status, data usage, GPS, BM6 GATT) in a
background thread, independent of the Settings cadences. The cards pick
the fresh values up on their own (they already poll `/api/data` every
5 s). This decouples viewing from transmission: the Settings thresholds
can be raised (SIM savings) while keeping on-demand data on the dashboard.
The KNOT log download is NOT forced by this button (it keeps its own
hourly cadence; the knot-logs page has its own "Download now").

### Single log download + manual fetch (v1.36.4)

There is now exactly **one** `/rest/log` download in the app: the one
`replay_gps_buffer()` already made on the `GPSBUF_POLL_SECONDS` cadence
(Settings, default 3600 s = 1 h). The same rows feed the server-side
archive, the GBUF replay, the LTE-reset tracker and the `last_reboot` /
`last_gps_revive` state of the Knot status card (the separate 15-minute
download the card used before is gone). Right after a coverage gap the
download is forced, as usual.

The **KNOT logs** page gains a **Download now** button (POST
`/api/knot/logs/fetch`): it forces the download immediately in a
background thread, then polls the archive list and opens the new
snapshot when it lands (~2-60 s depending on LTE).

Since v1.36.3 the card also shows the **GPS revive** row: the time of the
last `gps-revive` re-initialization (the KNOT-side scheduler that re-inits
the GPS port after 15 minutes with 0 satellites — see the GPS recovery
section), or "never (satellites OK)". The information is extracted from
the same throttled `/rest/log` download already used for the last-reboot
row, so it costs no additional SIM traffic.

### GPS buffer and no-coverage recovery (v1.22.x)

A small script on the KNOT (`gps-buffer`, scheduler every 5 min) writes one
log line with the current GPS fix — marker `GBUF|lat|lon|speed|bearing|sat|time`
— to the KNOT's persistent log. The log survives reboots and days without
connectivity, so positions keep being recorded even when the boat is out of
cellular coverage (the dashboard cannot poll the KNOT in that window). When
the tunnel is up again, the app replays every new `GBUF` line to the same
position-history backend, tagging the points `source=buffer`. The backend's
< 25 m dedup keeps the track clean. On the **track page** buffered points
render as dashed orange circles with a "no coverage" tag and a legend, both
in the web view and in the KML export.

The KNOT-side companion is an **LTE-aware watchdog** (script `watchdog-tunnel`,
scheduler every 5 min): when the ping to the WireGuard relay fails it first
checks the modem state — if the LTE is not in service (out of coverage while
sailing) it does nothing and logs "no action"; it only resets the LTE
interface (and reboots after three consecutive failures) when the modem is
connected but the tunnel is stuck.

A second KNOT-side script, **`ble-crash-capture`** (scheduler `check-ble-watchdog`
every 30 s), captures the BLE driver crashes behind the GATT drops: when the
bt1 scanner disappears or the bt1 controller goes offline for two consecutive
checks, it logs a warning with the exact RouterOS time, runs `/system
sup-output` immediately (at most once per 30 min), and attempts the scanner
recovery. Two lessons from the 2026-10-22 crash on knotCalm:

- `/iot bluetooth scanners` has **no `add` command** — its items are fixed and
  tied to the bluetooth device (exports show `set bt1`). The old recovery line
  `/iot bluetooth scanners add name=bt1` always failed with
  `bad command name add`. The correct verb is `set bt1 disabled=no`, and only
  once the driver is online again.
- When the bt1 controller itself is offline (all counters zero, public address
  00:00:00:00:00:00) no console command recovers it: a **KNOT reboot** reloads
  the driver, and the scanner is recreated automatically on load. The script
  now logs exactly that in its `on-error` branch.

The telemetry LXC collects the rif files: `/root/knot-rif-collector.sh`
(cron every 5 min) watches the KNOT log for the crash marker and archives
`supout.rif` to `/root/knot-rifs/ble-crash-<timestamp>.rif` (crashes captured:
2026-09-28 and 2026-10-22).

### Timezone labelling (v1.24.0/v1.25.0)

The KNOT clock is synced from GPS (`set-system-time=yes`, no NTP: the GPS
works at sea, NTP would depend on the tunnel). The container runs with
`TZ=Europe/Rome`, the same offset as the boat. Every clock time shown in the
UI carries an explicit label (e.g. `UTC+0200`, computed at runtime so DST is
handled automatically), and live GPS timestamps are stored tz-aware
(`...T08:24:54+02:00`).

### Victron devices manager (v1.26.0–v1.27.0)

Encrypted Victron Instant Readout advertisements (SmartSolar chargers,
SmartShunt battery monitors, BMV) are decoded directly. Devices are managed
from the Settings page, **Victron devices**: a list of configured devices;
clicking one opens an edit box with MAC, part number, encryption key
(from VictronConnect → Product Info → Instant Readout), serial, PUK and
BT PIN. With serial + PUK filled, the key is derived automatically on the
first successful decode and locked in. The configuration is stored in
`data/runtime_settings.json` (`VICTRON_DEVICES`), survives restarts, and can
also be seeded from the `VICTRON_*` env vars (single legacy device). Multiple
devices are supported: each is decoded independently; a **SmartShunt card**
(battery voltage, SoC, battery current with sign, consumed Ah) appears on
the dashboard when a battery-monitor readout decodes. The battery-monitor
payload is a packed bit-field (victron-ble layout: remaining min, voltage,
alarm, aux, aux mode, current in mA, consumed Ah, SoC).

### KML export for Google Earth (v1.23.0)

The track page has an **Export KML for Google Earth** button that downloads
the selected date range as a KML file: the live track as a blue line,
no-coverage (buffered) points as an orange line — matching the web view.

## 4. Dashboard

- Dark theme, responsive, auto-refresh every 5 s, boat name in the header
- **BM6 card**: voltage (GATT source), SoC with progress bar, temperature
  ("CPU temperature"), state, RSSI
- **MPPT card**: presence, RSSI, technical note when registers are unreachable
- **GPS card**: coordinates, **speed in knots** (converted from the KNOT km/h;
  `speed_kmh` also present in the API), course, satellites, altitude
- **LTE card**: RSRP as the main value with a qualitative rating (Excellent >
  -80, Good > -95, Weak > -110, Poor below), RSRQ, SINR, RSSI, operator, band
- **Map**: Leaflet + OpenStreetMap with the OpenSeaMap nautical overlay
  (buoys, lights, shallows) as the default view; Google Maps toggle
- **Track history page** (`/nautilus/track`): polyline of saved positions with
  hover tooltips (date/time, speed in knots, course with compass direction);
  filters by date range or last N points
- Clear indicators when a sensor stops transmitting (cards show "no data")
- `/api/data` returns the full state as JSON:

```json
{
  "bm6":  {"voltage": 13.29, "voltage_source": "gatt", "soc": 76,
           "temperature": 33, "state": "OK", "rssi": "-40"},
  "mppt": {"adv_name": "BT-PQCC2430", "rssi": "-35", "telemetry": false},
  "gps":  {"latitude": 41.0026, "longitude": 9.5599, "valid": true,
           "speed_kn": 0.0, "true_bearing": 18.4, "satellites": 8,
           "altitude_m": 3.0},
  "lte":  {"operator": "…", "band": "B7", "rsrp": -98.0, "rsrq": -19.0,
           "sinr": -4.0, "rssi": -63.0, "quality": "…"},
  "version": "…", "last_poll": "15:49:30", "updated": "2026-09-05T15:49:30"
}
```

## 4a-bis. Eco mode (night OR stationary)

From v1.36.0 the reduced (night) polling values apply when the boat is
in the night window **or** has been stationary (last GPS fix below
`STATIONARY_SPEED_KN`) for `STATIONARY_ECO_MINUTES` minutes. The BM6
GATT cycle gets its own eco value (`GATT_POLL_SECONDS_NIGHT`, 0 = keep
the day cadence). As soon as the GPS reports movement the day values
apply again, with no delay. The live status is exposed as `eco_mode`
in `GET /api/data` and in `GET /api/settings`.

## 4b. Adaptive GPS reporting

The GPS monitor call to the KNOT is blocking (~15–20 s) and keeps the radio
busy, which matters on a battery-powered boat. When the last valid fix shows a
speed below `STATIONARY_SPEED_KN`, the gps loop skips the KNOT call entirely
until `GPS_STATIONARY_INTERVAL` seconds have passed since that fix; while
moving it polls at the normal cadence. The current mode is exposed in
`/api/data` as `gps.report_mode` (`"moving"` / `"stationary"`).

## 4c. Solar production history and forecast

At every poll cycle the app samples the solar power (W) from whichever source
is available — Victron `solar_power_w`, Power Queen MPPT `watt`, or BL917
`i_charge × v_bat` — and appends it to a local SQLite database
(`SOLAR_DB`, default `data/nautilus.db`, table `solar_samples`; mount the
directory as a volume to persist it).

The dashboard shows a graph of the day's production (30-minute averages) with
yesterday's curve and a forecast (average of up to 7 previous days with data)
overlaid; the card header shows the approximate Wh produced today.

The `SOLAR_HISTORY_DAYS` setting is a maximum, not a waiting period: one
eligible day with samples is enough to generate a forecast. Yesterday is shown
as its own grey curve and is **excluded** from the forecast average, which uses
recorded days starting two days ago. On a new installation the forecast is
therefore `null` for the first two calendar days: tomorrow shows today's curve
as yesterday, and the first forecast appears the day after tomorrow. A useful
average requires complete recorded days, not only a few nighttime samples.
The same timing applies to the **Current used** forecast.

The solar data is served by `/api/solar/daily`:

```json
{"today": [[9.5, 12.3], ...], "yesterday": [[...]],
 "forecast": [[...]] | null, "today_wh": 45.6, "yesterday_wh": 61.2,
 "history_days": 3}
```

Note: on boats whose MPPT registers are unreachable (Power Queen behind the
RouterOS limitation, see §2.2) no samples are recorded until that path or a
BL917/Victron device provides power data.

## 4d. Consumption history and energy stats

Consumption (W) is sampled the same way from the load current
(`i_load × v_bat`, Victron or BL917 load output) into the `load_samples`
table, served by `/api/load/daily` (today/yesterday/forecast curves) and
shown in the dashboard as a "Current used" card next to solar production.

The `/stats` page shows the cumulative energy accounting:

- average solar day per month as per-month mini charts (grid under the monthly table), each titled with the month's Wh and peak; same Y scale on every chart so months compare directly (API: `/api/stats/monthly-curve`)
- bar comparison of produced vs consumed per month, shown in Wh (boat-scale values; a day is a fraction of a kWh)
- yearly table (produced, consumed, net) in kWh
- monthly table with net balance (Wh)

Totals come from `/api/stats/totals` (kWh estimated from 60 s samples:
`sum(watt) × 60 / 3.6M`). Samples persist in `SOLAR_DB`.

## 4e. Settings page and extended adaptive polling

The `/settings` page (Settings tab in the dashboard header) exposes all
polling parameters with live editing; values apply within one cycle without
restarting the container. Saves are in-memory runtime overrides: a container
restart restores the `.env` values ("Reset all" does the same immediately).

| Setting | Range | Purpose |
|---|---|---|
| `POLL_SECONDS` | 60–3600 | Main BLE/LTE data poll (solar & load sampling included) |
| `POLL_SECONDS_NIGHT` | 0–3600 | Reduced poll during the night window (0 = night mode off) |
| `GATT_POLL_SECONDS_NIGHT` | 0–3600 | Reduced BM6 GATT cadence in eco mode (0 = same as day) |
| `STATIONARY_ECO_MINUTES` | 0–1440 | Minutes below the stationary threshold before eco mode engages |
| `NIGHT_START` / `NIGHT_END` | 0–23 | Night window, local time |
| `GPS_POLL_SECONDS` | 60–3600 | GPS cadence while moving |
| `GATT_POLL_SECONDS` | 60–3600 | BM6 GATT read cadence |
| `STATIONARY_SPEED_KN` | 0–20 | Stationary threshold for the adaptive GPS skip |
| `GPS_STATIONARY_INTERVAL` | 30–7200 | GPS interval while stationary |
| `SOLAR_HISTORY_DAYS` | 1–30 | Maximum eligible days with samples used in the forecast (starting two days ago; yesterday excluded) |

API: `GET/POST /api/settings` (POST accepts a JSON object with numeric
values, `null` clears an override). Limits are enforced server-side.

## 4f. Load current source

"Current used" reads the MPPT **load output** (`i_load × v_bat`), i.e. only
the devices wired to the controller's LOAD terminals. Loads connected
directly to the battery (e.g. via a 12 V distribution panel) are not visible
to it; a battery shunt is required to measure total boat consumption.

## 4g. SIM data usage

The **Data usage** card estimates the SIM's monthly LTE traffic: the app
samples the KNOT's WireGuard peer counters (`rx`/`tx` of the tunnel to the
relay) every `DATA_USAGE_POLL_SECONDS` seconds and accumulates the deltas
per day in the `data_usage` table of the same SQLite DB as the solar
history. The card shows the month-to-date total against the
`DATA_BUDGET_MB` budget (progress bar turns amber at 75 %, red at 90 %),
plus the daily average and a month-end projection. Counter resets (KNOT
reboot) are detected and only add up positive deltas. The tunnel carries
all telemetry traffic, so it is a close approximation of the SIM's data
consumption; traffic the router itself generates outside the tunnel
(RouterOS updates, DDNS) is not counted.

## 5. Position history (optional backend)

Valid GPS fixes are POSTed to an external "conticini" management app
(`CONTICINI_BASE + /internal/boat/position`), authenticated with the
`X-Internal-Token` header. The backend deduplicates fixes closer than 25 m
(a boat moored in port produces one point). Nautilus proxies
`/api/boat/track-history` to the backend so the dashboard can draw the
historical track. Both features are inactive when `INTERNAL_TOKEN` is empty.

## 6. Running

```bash
cp .env.example .env   # fill in your values
docker compose up -d --build
```

Quick checks:

```bash
docker logs -f nautilus-telemetry
curl -s http://localhost:8080/api/data | python3 -m json.tool
```

## 7. Troubleshooting

### LTE modem firmware (Quectel EC25)

The modem firmware is checked and upgraded directly from RouterOS (no
external QFlash/USB needed):

    /interface lte firmware-upgrade lte1              # check installed/latest
    /interface lte firmware-upgrade lte1 upgrade=yes  # install latest (FOTA)

Cat-4 modems have full update support; an internet connection is required
(the LTE link itself is fine). knotCalm verified up to date on 2026-10-05
(EC25EUGAR08A04M4G_A0.301) — the GNSS-not-reviving behavior is not a
firmware issue.

### GPS stays at 0 satellites after a KNOT reboot or LTE reset

The Quectel EC25 modem's GNSS session does not come back on its own after
an interface LTE reset or a full reboot: `gps monitor` shows 0 satellites
with data-age equal to the uptime. Deploy the `gps-revive` scheduler on
the KNOT (every 5 min, 3 consecutive dead checks -> disable/enable the GPS
port, i.e. a fresh `AT+QGPS` session). Meanwhile the dashboard shows the
last valid fix, labelled as stale with its age.

| Symptom | Cause | Fix |
|---|---|---|
| BM6 voltage missing > 5 min | GATT connection dropped | The thread re-establishes it on the next cycle; `docker logs` shows "GATT BM6 fallito" |
| 400 errors on connect | BM6 already connected (or slots full) | The app reuses the connection; check `GET .../connections` |
| GPS missing | Blocking call / timeout | Test with curl and a 90 s timeout; the KNOT needs open sky |
| Odd BM6 temperature | Taken from ADV instead of GATT | Unreliable ADV value; overwritten when GATT is active |
| No MPPT register data | write-no-response unsupported via REST | Structural limitation, see §2.2 |
