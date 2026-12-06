# Bambu Spool Scan — a Flipper Zero app for cataloguing Bambu Lab filament

Rapid-scan Bambu Lab spool RFID tags with a Flipper Zero and get a CSV inventory out the other end.
Hold a spool hub against the back of the Flipper: the app derives that tag's MIFARE Classic keys from its UID
**on the device**, reads the data blocks, shows the filament type, colour hex (with the Bambu colour name when
known), nominal weight, length and production date, beeps, and appends a row to
`SD/apps_data/bambu_spool/spools.csv`. A tag scanned twice in one session gives a yellow blink and no duplicate row.
14 spools in ~10 minutes, no PC, no dictionary files.


## Install
1. Flipper firmware **1.5.x** (release). Built against SDK 1.5.1 / API 88.2 — older firmware refuses the app.
2. Copy `dist/bambu_spool.fap` to the SD card at `apps/NFC/bambu_spool.fap` (qFlipper, the mobile app's file
   manager, the SD card in a reader, or `tools/flipper-push.ps1` / `tools/flipper-cli.py` over the USB serial CLI).
3. Apps → NFC → **Bambu Spool Scan**. Optionally pin it as a Favorite App (Settings → Desktop).

## Use
- Green beep + vibration = decoded and saved. Yellow = already scanned this session. Red = read failed (not a
  Bambu tag, or it moved before the read finished — hold it flat and still for a second).
- **OK** shows counters (ok / dup / fail). **Back** exits.
- The CSV keeps the raw blocks 1/2/4/5/6/12/14/16 as hex, so anything the app doesn't decode can be decoded later.

## Getting the CSV off the Flipper
- Any file manager, or over USB serial with no qFlipper: `tools/flipper-push.ps1 -Port COM3 -Pull
  /ext/apps_data/bambu_spool/spools.csv -To spools.csv` (Windows, PowerShell 5.1) or
  `tools/flipper-cli.py pull /ext/apps_data/bambu_spool/spools.csv spools.csv` (Linux, pyserial).
- `tools/bambu-inventory` merges CSVs (and, optionally, a Bambu printer's AMS tag log from `tools/bambu-ams-log`)
  into a JSON store and regenerates a Markdown table — edit the paths at the top for your own setup.

## How it works
Bambu tags are MIFARE Classic 1K with per-tag keys: `HKDF-SHA256(ikm = UID, salt = Bambu master key,
info = "RFID-A\0")`, 16 × 6-byte key A. Both the derivation and the block layout come from the
[Bambu-Research-Group/RFID-Tag-Guide](https://github.com/Bambu-Research-Group/RFID-Tag-Guide) project — this app
just does it on the Flipper. mbedtls is not exported to Flipper apps, so SHA-256/HMAC are implemented inline.

## Build
```
pip install ufbt && ufbt update --channel=release
cd app && ufbt            # -> dist/bambu_spool.fap
```
Gotcha: `sprintf` is not resolvable in a FAP (use `snprintf`).

## Tools
| file | what |
|---|---|
| `tools/flipper-push.ps1` | Windows: push a file / pull a file / launch an app over the Flipper's USB serial CLI (DTR+RTS must be asserted; qFlipper holds the port exclusively, close it first) |
| `tools/flipper-cli.py` | the same for Linux/macOS (pyserial) |
| `tools/bambu-keys` | print the 16 keys for a UID (for the stock NFC app's user dictionary) |
| `tools/bambu-tag` | decode a full Flipper `.nfc` dump or raw 1 KB dump |
| `tools/bambu-ams`, `tools/bambu-ams-log` | read what is loaded in a Bambu P1S/X1C AMS over LAN MQTT (access code + serial in `~/.config/bambu/env`) |
| `tools/bambu-inventory` | merge scans + AMS log → inventory table |
| `tools/bambu-studio-filament` | generate a Bambu Studio *custom filament* (Filament Manager entry + preset + `.info`) for a third-party spool and install it into Studio's user profile folder (edit the host/paths at the top; Studio must be closed while files are written) |

## License
MIT. Tag format and key derivation research © the Bambu-Research-Group contributors (see their repo for licensing).
Not affiliated with Bambu Lab.
