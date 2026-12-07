# ⚡ goSniffer: IEC 60870-5-104 & Modbus/TCP Sniffer

`goSniffer` is a command-line tool that captures and decodes industrial protocols on TCP/IP:

* **IEC 60870-5-104**: complete APCI (I/S/U frames) and every ASDU type defined in IEC 60870-5-101/104.
* **Modbus**: every public function code, exceptions, and request/response correlation, over TCP (MBAP),
  UDP (`--udp`) or RTU framing tunnelled through TCP/UDP gateways (`--rtu`, CRC-checked).

It captures live (libpcap/Npcap) or reads `pcap`/`pcapng` files. It reassembles TCP streams, so frames
split across segments or packed into a single segment are decoded correctly. Output is a
Wireshark-style detail view or a compact one-line-per-frame view.

For production it can also run unattended:

* **`record`** writes all IEC 104 / Modbus traffic to rotating `pcap` files with retention limits.
* **`--json`** logs every process value (measurement, state, counter, command, register) as JSON Lines.
* **`--points-out`** keeps a live CSV table with one row per point (last value, min/max, changes, last command).
* **`--signals`** loads your point list / register map, so values carry names, units and engineering scaling.

## ✨ Features

### Capture engine (both protocols)

* **Live capture** by interface IP (`--ip`) or name (`--iface`), or **offline** from `pcap`/`pcapng` (`--read`).
* **TCP reassembly**: several APDUs/ADUs per segment, frames split across segments, retransmissions
  and overlaps (shown once), and capture gaps (reported, then resynchronised on the next valid header).
* **Out-of-order segments** are held for up to `--reorder-hold` (default 500 ms) and put back in order. A hole
  is declared a capture loss sooner when the receiver's ACK shows it already got the missing bytes.
* **IPv4 fragment reassembly** (the BPF filter also lets non-first fragments through).
* **UDP transport** for Modbus/UDP.
* **IPv4 and IPv6**, **802.1Q VLAN** (the BPF filter matches tagged traffic too), Linux SLL, and loopback.
* **Ordered, race-free output**: one processing goroutine, so the printed order is the capture order.
* **Capture timestamps** (not processing time) and the **frame number** for cross-checking in Wireshark.
* **Direction**: `Master → Slave` / `Slave → Master` from the server port, plus `TX`/`RX` relative to `--ip`.
* **TCP events**: SYN, SYN-ACK, FIN, RST, retransmissions and gaps (pure ACKs with `--show-acks`).
* **End-of-run summary** on Ctrl+C or end of file: packet, frame and loss counters plus protocol statistics.

### IEC 60870-5-104

* APCI: I (N(S)/N(R)), S (N(R)) and U (STARTDT/STOPDT/TESTFR act/con) with strict validation.
* ASDU header: type, SQ, number of objects, **cause of transmission (6 bits) + P/N + Test + originator address**,
  and common address.
* All type identifications:
  * Monitoring: `M_SP_*`, `M_DP_*`, `M_ST_*`, `M_BO_*`, `M_ME_NA/NB/NC/ND` and their time-tagged variants
    (CP24 and CP56), `M_IT_*` counters, `M_EP_*` protection events, `M_PS_NA_1`.
  * Control: `C_SC/DC/RC/SE/BO` with and without CP56 time (select/execute, qualifier of command).
  * System: `M_EI_NA_1`, `C_IC_NA_1`, `C_CI_NA_1`, `C_RD_NA_1`, `C_CS_NA_1`, `C_RP_NA_1`, `C_TS_TA_1` (+ 101-only `C_TS_NA_1`, `C_CD_NA_1`).
  * Parameters: `P_ME_NA/NB/NC`, `P_AC_NA_1`.
  * File transfer: `F_FR`, `F_SR`, `F_SC`, `F_LS`, `F_AF`, `F_SG`, `F_DR`, `F_SC_NB`.
* Quality descriptors (IV, NT, SB, BL, OV, EI), CP56Time2a with SU/IV flags and day of week,
  and out-of-range time values flagged.
* **Session checks** per connection: N(S) gaps, duplicates and regressions; N(R) acknowledging unseen frames;
  more than **k** unacknowledged I-frames; first N(S) ≠ 0 on a newly opened connection.
* Negative confirmations and "unknown type/cause/CA/IOA" causes are highlighted.
* Malformed, truncated or unknown ASDUs are reported with their undecoded bytes (never silently dropped).

### Modbus/TCP

* MBAP header and all public function codes: 01–08, 11, 12, 15, 16, 17, 20–24 and 43/14
  (Read Device Identification); user-defined and unknown codes are shown raw.
* Exception responses with all standard exception codes (01–06, 08, 0A, 0B).
* **Request/response correlation** per connection and transaction ID. This gives the response time (RTT),
  start addresses for response values, unit and function mismatch checks, transaction-ID reuse detection,
  and **timeouts for unanswered requests**.
* Request vs. response is decided from the server port, not guessed from the payload length.
* Spec validation: quantity limits, byte counts, coil values (`0xFF00`/`0x0000`), and address overflow.
* Register values as `u16`/`i16`/hex, with optional 32-bit interpretation (`float32`, `int32`/`uint32`)
  in any byte order (`abcd`, `cdab`, `badc`, `dcba`). Coils and inputs are limited to the requested quantity.

### Recording and process values

* **Raw recording** to rotating `pcap` files (by size and/or aligned time interval) with retention by age,
  number of files and total disk space. Packets are written *before* decoding, so a decoder problem never
  costs raw data. Use the `record` command, or `--write` on `sniff` to record and decode in one process.
* **Process values**: every IEC 104 information object with a value and every Modbus register/coil read or
  written becomes one record with capture time, frame number, device, address, type, cause, quality and
  value. Display filters (`--filter`, `--points`, `--unit`...) do not apply: everything is recorded.
* **Point table**: one CSV row per point, rewritten atomically every `--points-every`.
* **Signal map**: names, units, `scale`/`offset`, and Modbus data types (`u16`, `i16`, `u32`, `i32`, `f32`
  with byte order) from a CSV file. Named values are also shown in the live output.
* **Service-ready**: `--quiet` keeps only the summaries. On **Windows** the binary installs itself as a native
  service (`service install`, auto-start, restart on failure, clean stop); on Linux there are systemd units.
  See [Windows production](#-windows-production).

## 🚀 Getting Started

### Prerequisites

* **Go** 1.24 or later.
* **libpcap** (Linux/macOS) or **Npcap** (Windows) for live capture:
  * Debian/Ubuntu: `sudo apt-get install libpcap-dev`
  * RedHat/CentOS: `sudo yum install libpcap-devel`
  * macOS: `brew install libpcap`
  * Windows: install [Npcap](https://npcap.com/) (default options are fine). `104Scan.exe` loads Npcap at
    run time, so it is built without cgo and needs no SDK.

Live capture needs privileges (root, `CAP_NET_RAW`/`CAP_NET_ADMIN`, or Administrator on Windows).
Reading capture files does not.

### Build

```bash
git clone https://github.com/eduard-mazo/goSniffer.git
cd goSniffer
make build               # web interface (needs Node.js 24 and pnpm) + 104Scan
```

`go build -o 104Scan .` alone also works and needs no Node, but leaves out the web interface (see
[Web interface](#web-interface-ui)).

For Windows, from the development machine (no cgo, no Npcap SDK; the web interface is embedded):

```bash
make windows             # → 104Scan.exe
make dist-windows        # → dist/goSniffer-windows-amd64.zip (exe, service scripts, sample signal map, README)
```

The capture PC needs only the exe and Npcap: no Go, Node or internet access.

Or with the Makefile (`make help` lists every target):

```bash
make              # gofmt check + vet + tests + build
make test-unit    # tests that don't need libpcap
make race         # tests with the race detector
make demo         # write sample captures to demo/ and decode them
# Without libpcap-dev installed system-wide, point cgo at a copy of the headers/library:
make build PCAP_INCLUDE=/path/usr/include PCAP_LIB=/path/lib
```

## 💻 Usage

```bash
./104Scan ui                             # web interface for everything below (http://127.0.0.1:8104)
./104Scan list-interfaces                # list capture interfaces and their IPs
./104Scan sniff iec104 [flags]           # IEC 60870-5-104
./104Scan sniff modbus [flags]           # Modbus/TCP
./104Scan record [flags]                 # raw capture to rotating pcap files
```

### Web interface (`ui`)

`./104Scan ui` serves a web interface embedded in the binary (no internet access or install needed) and
opens the browser. It runs every command with forms instead of flags:

* **IEC 104, Modbus, Recording**: every flag of `sniff iec104`, `sniff modbus` and `record`, grouped as
  source, filters, display, process values, rotation and advanced, with the CLI's own defaults and help.
  The exact command line is shown under the form, ready to copy into a console or a service.
* **Live output**: the console fills the screen. A run bar shows the state, the frame count, frames per
  second over the last minute and the warnings, which also work as a filter. Search acts on whole frames.
  Runs with `--points-out` get a **Points** tab with the point table. Output can be downloaded as text, and
  a finished run can be loaded back into the options. The options are a side panel that folds away when a
  run starts.
* **Interfaces**: the capture cards, and which one new forms use by default.
* **Services** (Windows): install, start, stop, check and uninstall services from a form or a preset.
  Needs goSniffer opened as Administrator. On Linux the page builds the command line to copy.
* **Settings**: default interface and signal map, console preferences, and saved presets. They are kept
  per user in `ui-settings.json` (`%AppData%\goSniffer` on Windows, `~/.config/goSniffer` on Linux).

Each run is a child process of the same binary, so the interface does exactly what the CLI does. Stopping a
run closes its files cleanly, like Ctrl+C; closing `ui` with Ctrl+C stops everything it started. Paths are
on the capture PC; relative ones resolve from the folder `ui` was started in. At most 4 runs go at once, and
each keeps at most 20 000 lines or 8 MB of output in memory. The top bar shows the host's CPU, memory and
disk.

| Flag | Description |
|---|---|
| `--listen` | Address to listen on (default `127.0.0.1:8104`, this PC only) |
| `--open` | Open the browser at start (default `true`) |
| `--settings` | Settings file (default in the user's configuration folder) |
| `--token` | Access key. Listening on any other address than loopback always requires one: a random key is generated and printed in the URL if none is given |

The interface can start captures and install services, so by default it only answers on this PC, and it
rejects requests from other web pages and other host names.

The page is built from `web/` (Vue 3, TypeScript, Tailwind CSS and Vite, the same stack and design tokens as
ROCIO) into `internal/webui/static/`, which `go build` embeds. Node.js 24 and pnpm are needed only on the
machine that builds: `make build`, `make windows` and `make dist-windows` run `make web` first, and skip it
when nothing in `web/` changed. The capture PC only gets the exe. A binary built with plain `go build` and no
`make web` still works from the command line; its `ui` page explains how to include the interface.

To work on the interface, start `./104Scan ui` and run `make web-dev` in another console: Vite serves the
page with hot reload on `http://localhost:5173` and forwards `/api` to the running `ui`
(`UI_TARGET=http://127.0.0.1:9000 make web-dev` for another address).

### Common flags

| Flag | Description |
|---|---|
| `--ip <IP>` | Local interface IP: selects the interface and labels frames TX/RX |
| `-i, --iface <name>` | Capture interface: its name, the Windows name (`"Ethernet 2"`) or a unique part of the description (`I350`). Alternative to `--ip` |
| `-r, --read <file>` | Read a `pcap`/`pcapng` file instead of capturing live |
| `-p, --port <list>` | Server TCP port(s), comma separated (default 2404 / 502) |
| `--target <IPs>` | Only traffic to/from these remote hosts (comma separated) |
| `--bpf <expr>` | Extra BPF expression ANDed with the generated filter (live only) |
| `-c, --compact` | One line per frame plus its values |
| `--raw` | Hex dump of every frame (and of discarded bytes) |
| `--show-acks` | Also show pure TCP ACKs |
| `--snaplen <n>` | Bytes captured per packet (default 65535) |
| `--reorder-hold <d>` | How long an out-of-order TCP segment waits for the hole to fill (default `500ms`, `0` = off) |
| `-q, --quiet` | Don't print frames; only the end-of-run summaries (for services) |
| `-w, --write <dir>` | Also record the raw packets to rotating `pcap` files in this directory |
| `--json <file>` | Log every process value as JSON Lines (see [Process values](#-process-values)) |
| `--points-out <file>` | Write the point table CSV |
| `--points-every <d>` | Rewrite the point table this often (default `30s`, `0` = only at the end) |
| `--signals <file>` | Signal map CSV: names, units, scaling, Modbus data types |
| `--rotate-size`, `--rotate-every`, `--keep`, `--max-files`, `--max-disk` | Rotation and retention of `--write` and `--json` files (see [`record`](#-recording-in-production)) |

### IEC 104 flags

| Flag | Description |
|---|---|
| `--filter <list>` | Categories `digital, double, step, bitstring, analog, counter, protection, control, system, parameter, file, link`, type names (`M_ME_NC_1`) or numeric IDs (`13`) |
| `--points <list>` | Information object addresses, e.g. `[100,101]` or `100-200,305` |
| `--ca <list>` | Common addresses of ASDU, e.g. `1,2` or `1-10` |
| `--k <n>` | Warn when more than *n* I-frames are unacknowledged (default 12, 0 = off) |
| `--cot-size <n>` | Cause-of-transmission octets: `2` (standard) or `1` (no originator address) |
| `--ca-size <n>` | Common-address octets: `2` (standard) or `1` |
| `--ioa-size <n>` | Information-object-address octets: `3` (standard), `2` or `1` |

`link` selects S- and U-frames. They are shown by default, but hidden when a type, point or CA filter is active
unless `link` is included.

### Modbus flags

| Flag | Description |
|---|---|
| `--unit <list>` | Unit IDs, e.g. `1,2` or `1-10` |
| `--func <list>` | Function codes, e.g. `3,16` (exceptions match their base function) |
| `--addr <list>` | Only transactions touching these addresses, e.g. `100-120,400` |
| `--float32 <order>` | Show register pairs as float32: `abcd`, `cdab` (default), `badc`, `dcba`, `none` |
| `--int32 <order>` | Show register pairs as int32/uint32 (default `none`) |
| `--max-items <n>` | Maximum registers/bits listed per frame (0 = all) |
| `--timeout <d>` | Report requests without a response after this time (default `5s`) |
| `--udp` | Modbus over UDP instead of TCP |
| `--rtu` | RTU frames (unit + PDU + CRC-16, no MBAP) as sent by serial-to-Ethernet gateways; usually with `--port` |

With `--rtu` there is no transaction ID: RTU is strictly request/response, so each connection has one outstanding
request and the next response is matched to it.

### Examples

```bash
# Live IEC 104 on the interface with this IP, only measurements and single points
./104Scan sniff iec104 --ip 192.168.1.10 --filter analog,digital

# One RTU, some points, compact view
./104Scan sniff iec104 -i eth0 --target 10.0.0.5 --points 100-200,305 --compact

# Commands and link-layer frames from a capture file
./104Scan sniff iec104 -r substation.pcapng --filter control,system,link

# Modbus holding registers 100-120 of unit 1, big-endian floats
./104Scan sniff modbus --ip 192.168.1.10 --unit 1 --func 3,16 --addr 100-120 --float32 abcd

# Non-standard ports
./104Scan sniff modbus -r plant.pcap --port 502,5020 --compact

# Names and units from the signal map, values to JSON and a point table
./104Scan sniff iec104 -i eth1 --compact --signals signals.csv --json values/iec104.jsonl --points-out points.csv

# Production logger: no frame output, daily JSON files kept 90 days, plus the raw pcaps
./104Scan sniff modbus -i eth1 --quiet --signals signals.csv --json /srv/gs/values/modbus.jsonl \
    --rotate-every 24h --keep 90d --points-out /srv/gs/points-modbus.csv --write /srv/gs/pcap
```

### Output

Compact mode (`--compact`):

```text
03:04:05.008 #8      IEC104  10.10.0.20:2404 → 10.10.0.5:51000  Slave → Master  I-frame  N(S)=1 N(R)=1 | M_ME_NC_1 (13) | inrogen | CA=1 | 2 obj
    IOA 1001    Val: 230.5  Q: good
    IOA 1002    Val: -1.25  Q: IV
03:04:05.012 #12     IEC104  10.10.0.20:2404 → 10.10.0.5:51000  Slave → Master  I-frame  N(S)=4 N(R)=2 | C_DC_NA_1 (46) | actcon NEG | CA=1 | 1 obj
    IOA 5000    DCS: ON (2)  QU: 1 (short pulse)  S/E: select
    ⚠ negative confirmation (P/N=1): request rejected by peer
03:04:05.007 #7      Modbus  192.168.1.20:502 → 192.168.1.10:41000  Slave → Master  Response  TID=0x0002 Unit=1 | FC01 Read Coils | 19 coils | RTT 1.000 ms
    [10-17]       1 0 1 1 0 0 1 1
    [18-25]       1 1 0 1 0 1 1 0
    [26-28]       1 0 1
```

Detail mode (default) prints a Wireshark-style block per frame (header, APCI/ASDU or MBAP/PDU sections, values,
warnings and, with `--raw`, a hex dump).

With `--signals`, mapped points get their name and engineering value:

```text
03:04:05.008 #8      IEC104  10.10.0.20:2404 → 10.10.0.5:51000  Slave → Master  I-frame  N(S)=1 N(R)=1 | M_ME_NC_1 (13) | inrogen | CA=1 | 2 obj
    IOA 1001    Val: 230.5  Q: good  → Busbar 1 voltage = 230.5 kV
    IOA 1002    Val: -1.25  Q: IV  → Busbar 1 frequency deviation = -1.25 Hz
03:04:05.005 #5      Modbus  192.168.1.20:502 → 192.168.1.10:41000  Slave → Master  Response  TID=0x0001 Unit=1 | FC03 Read Holding Registers | 4 registers | RTT 1.000 ms
    [100-101]     Tank 1 level = 12.5 m
    [102-103]     Tank 1 temperature = 100 degC
```

### Host protection

The capture PC has a more important job than goSniffer (SCADA, gateway, HMI), so goSniffer gives way.
`sniff iec104`, `sniff modbus`, `record` and `ui` always:

* run at below-normal priority, and use at most half the CPU cores;
* make Go's garbage collector work harder as goSniffer's memory nears `--max-mem`.

Every 5 seconds they also check the host. If a limit is crossed in a sustained way (one high reading is not
enough), the command stops cleanly: files are closed and the summary is written. It exits with code `3`,
and it does not start at all if the host is already short of memory or disk. A Windows service stopped this
way is restarted by the service recovery settings, and starts again only once there are resources.
`ui` stays up when a limit is crossed: it stops what it launched, refuses new runs until the host recovers,
and shows why.

| Flag | Default | Stops when |
|---|---|---|
| `--min-free-mem` | `10%` | the host has less free memory (3 readings in a row) |
| `--max-mem` | `1GB` | goSniffer itself uses more (2 readings) |
| `--max-cpu` | `90` | the host's CPU averages more than this % over 2 minutes |
| `--min-free-disk` | `5%` | less is free where the command writes: `--out`, `--write`, `--json`, `--points-out` (2 readings) |
| `--cpus` | `0` (half) | cores goSniffer may use |
| `--priority` | `low` | `normal` to compete with the rest of the host |

Sizes take `%` or a unit (`512MB`, `2GB`); `0` turns a check off. Options given to `ui` apply to everything
it launches, for example `104Scan.exe ui --max-mem 2GB --max-cpu 0`.

## 📼 Recording in production

`record` writes the raw traffic to disk without decoding it. It is passive: connect the capture interface
to a SPAN/mirror port or a network TAP. It never transmits, so it cannot disturb RTUs or PLCs.

```bash
# All IEC 104 and Modbus traffic (TCP and UDP, ports 2404 and 502), a new file every 100 MB or every hour,
# files older than 7 days or beyond 20 GB in total are deleted
sudo ./104Scan record -i eth1 --out /srv/gosniffer/pcap --rotate-size 100MB --rotate-every 1h --keep 7d --max-disk 20GB

# Only two RTUs on a non-standard port
sudo ./104Scan record -i eth1 --port 2404,2405 --target 10.1.1.20,10.1.1.21

# Everything except SSH
sudo ./104Scan record -i eth1 --port all --bpf "not port 22"

# Split an existing large capture into 50 MB files
./104Scan record -r big.pcapng --out parts --rotate-size 50MB
```

| Flag | Description |
|---|---|
| `--ip`, `-i, --iface` | Capture interface, as for `sniff` |
| `-r, --read <file>` | Re-record an existing capture (split by the rotation settings; no port filtering) |
| `-p, --port <list>` | TCP/UDP ports to record (default `2404,502`), or `all` |
| `--target <IPs>` | Only traffic to/from these hosts |
| `--bpf <expr>` | Extra BPF expression ANDed with the generated filter |
| `-o, --out <dir>` | Output directory (default `captures`) |
| `--prefix <name>` | File name prefix (default `capture`): `capture-20261205T101501Z.pcap` |
| `--rotate-size <size>` | Start a new file at this size (default `100MB`; `KB`, `MB`, `GB` are binary multiples) |
| `--rotate-every <d>` | Start a new file at each multiple of this interval, aligned to the clock (default `1h`) |
| `--keep <age>` | Delete files older than this (`12h`, `7d`, `2w`) |
| `--max-files <n>` | Keep at most this many files |
| `--max-disk <size>` | Keep at most this much disk space in total |
| `--status <d>` | Print progress this often (default `1m`, `0` = never) |
| `--snaplen <n>` | Bytes captured per packet (default 65535) |

File names carry the UTC start time, so they sort chronologically. Retention runs each time a new file
starts and never removes the file being written, so actual use can exceed `--max-disk` by up to one file.
On Ctrl+C or `SIGTERM` the current file is flushed and closed. Recorded files can be decoded later with
`sniff ... --read` or opened in Wireshark.

## 📈 Process values

### JSON Lines (`--json`)

One JSON object per value and per observation:

```json
{"t":"2026-01-02T03:04:05.008Z","frame":8,"proto":"iec104","device":"10.10.0.20","src":"10.10.0.20:2404","dst":"10.10.0.5:51000","station":1,"addr":1001,"type":"M_ME_NC_1","kind":"analog","cause":"inrogen","value":230.5,"text":"230.5","quality":"good","name":"Busbar 1 voltage","unit":"kV","eng":230.5}
{"t":"2026-01-02T03:04:05.015Z","frame":15,"proto":"modbus","device":"192.168.1.20","src":"192.168.1.10:41000","dst":"192.168.1.20:502","station":1,"space":"hr","addr":10,"type":"FC16","kind":"holding","cause":"write","command":true,"value":10,"text":"10"}
```

| Field | Meaning |
|---|---|
| `t`, `frame` | Capture time (UTC) and frame number, to find the packet in the pcap |
| `proto` | `iec104` or `modbus` |
| `device` | IP of the RTU/PLC (server side) that holds the point |
| `station` | IEC 104 common address (CA) or Modbus unit ID |
| `space` | Modbus only: `co` coils, `di` discrete inputs, `hr` holding, `ir` input registers |
| `addr` | IEC 104 IOA or Modbus address (0-based, as on the wire) |
| `type`, `kind` | ASDU type (`M_ME_NC_1`) or function (`FC03`); category (`analog`, `digital`, `double`, `counter`, `control`... or `coil`, `holding`...) |
| `cause` | IEC 104 cause of transmission (`spont`, `per/cyc`, `inrogen`, `act`, `actcon`...); Modbus `read` or `write` |
| `negative`, `command` | Negative confirmation (P/N); command or write towards the device |
| `value`, `text` | Raw numeric value (omitted when not finite) and the value as displayed (`ON (2)`) |
| `quality`, `dev_time` | IEC 104 quality (`good`, `IV`, `NT,SB`...) and the device's own time tag (CP56/CP24) |
| `name`, `unit`, `eng` | From the signal map: name, unit and `value × scale + offset` |

Without `--rotate-size`/`--rotate-every` the file is appended to (restarts never lose data). With them,
files are named `<name>-<UTC start>.jsonl` next to the given path, and `--keep`/`--max-files`/`--max-disk`
apply.

Modbus addresses are only known when the request was seen: a response whose request was not captured is
decoded on screen but produces no values.

### Point table (`--points-out`)

A CSV with one row per point (`protocol, device, station, space, address`), rewritten atomically every
`--points-every` and at exit:

| Column | Meaning |
|---|---|
| `name`, `unit`, `type`, `kind` | From the signal map and the last frame |
| `value`, `eng_value`, `text`, `quality`, `dev_time` | Last monitored value |
| `first_seen`, `last_seen` | First observation (any) and last monitored value |
| `updates`, `changes` | Monitored observations, and how many of them changed the value |
| `min`, `max` | Range of the engineering value (raw if unmapped) |
| `causes` | Counts per cause, e.g. `per/cyc:2880 spont:14 inrogen:2` (cyclic vs. event-driven) |
| `commands`, `last_command`, `last_command_time`, `last_command_cause` | Commands/writes to the point, e.g. `ON (2)` / `actcon NEG` |

### Signal map (`--signals`)

Frames only carry addresses. The signal map gives them meaning. It is a CSV with a header row; column order is
free and only `protocol`, `station` and `address` are required. Lines starting with `#` are comments.

```csv
protocol,device,station,space,address,name,unit,scale,offset,datatype,order
iec104,,1,,1001,Busbar 1 voltage,kV,1,0,,
iec104,,1,,4000,Transformer T1 load,%,100,0,,
iec104,,*,,2000,Breaker Q1 closed,,,,,
modbus,,1,hr,100,Tank 1 level,m,1,0,f32,cdab
modbus,,17,hr,107,Gateway flow,m3/h,0.1,0,,
modbus,192.168.1.60,1,ir,0,Remote I/O analog input 1,mA,0.01,0,,
modbus,,1,co,10,Pump 1 run,,,,,
```

| Column | Meaning |
|---|---|
| `protocol` | `iec104` or `modbus` |
| `device` | IP of the RTU/PLC; empty = any device. A device-specific row wins over a generic one |
| `station` | Common address or unit ID; empty or `*` = any |
| `space` | Modbus: `co`, `di`, `hr` (default), `ir` (also `coil`, `holding`, `4x`...) |
| `address` | IOA, or Modbus address as on the wire (register 40101 in "Modicon" notation is `hr` 100) |
| `scale`, `offset` | Engineering value = raw × scale + offset (defaults 1 and 0) |
| `datatype` | Modbus registers: `u16` (default), `i16`, `u32`, `i32`, `f32`. 32-bit types use `address` and `address+1` |
| `order` | Byte order of 32-bit types: `abcd` (default), `cdab` (word swap), `badc`, `dcba` |

IEC 104 values are already typed by the ASDU (normalized values arrive as -1…1, so a `scale` turns them into
engineering units). [`examples/signals.csv`](examples/signals.csv) is a commented sample that matches the
`make demo` captures.

### Analysing the data

The JSON Lines files load directly into most tools (`jq`, pandas `read_json(lines=True)`, DuckDB
`read_json_auto`, Elastic/Loki/Grafana, a spreadsheet via the point table CSV). For example:

```bash
# Every value change of one point
jq -c 'select(.station==1 and .addr==1001) | [.t, .eng // .value, .quality]' values/iec104.jsonl
# Invalid or not-topical values
jq -c 'select(.quality != null and .quality != "good")' values/iec104.jsonl
# Rejected commands
jq -c 'select(.command and .negative)' values/iec104.jsonl
```

An assistant such as Claude can work through these files in a session: list the points the network
carries, find stuck or flapping values and bad quality, follow commands and their confirmations, and
reconstruct the sequence of events around an incident. With the signal map it can explain the values in
plant terms. Check your site's OT security policy before sending process data outside the plant.

## 🪟 Windows production

### 1. Prepare the capture PC

* Install [Npcap](https://npcap.com/). Default options are fine; the services run as `LocalSystem`.
* Connect a dedicated network card to the switch's SPAN/mirror port or to a network TAP. It needs no IP
  address. Disabling IPv4/IPv6 on that card in its adapter properties keeps Windows from sending traffic on it.
* Keep the PC clock synchronised (NTP / domain time): value and file timestamps are the capture time.
* Exclude `C:\ProgramData\goSniffer` from real-time antivirus scanning: it receives a continuous stream of writes.

### 2. Find the interface and try it

In a PowerShell console **as Administrator**, from the unzipped `dist-windows` package:

```powershell
.\104Scan.exe list-interfaces
# → Nombre: \Device\NPF_{9B2C...}
#   Windows: Ethernet 2
#   Descripción: Intel(R) I350 Gigabit Network Connection #2

.\104Scan.exe sniff iec104 --iface "Ethernet 2" --compact --signals signals.csv
.\104Scan.exe sniff modbus --iface "Ethernet 2" --compact --signals signals.csv
```

`--iface` accepts the `\Device\NPF_{...}` name, the Windows name shown in *Network Connections*, or a unique
part of the description. Stop with Ctrl+C.

### 3. Install the services

```powershell
.\install-services.ps1 -Interface "Ethernet 2"
```

This copies `104Scan.exe` to `C:\Program Files\goSniffer`, copies the sample `signals.csv` to
`C:\ProgramData\goSniffer` (only if there is none yet: replace it with your point list), and installs and
starts three services. They start automatically after boot (delayed, after Npcap), restart on failure, and
close their files cleanly when stopped or at shutdown:

| Service | Command | Output in `C:\ProgramData\goSniffer` |
|---|---|---|
| `goSniffer-record` | `record` (ports 2404 and 502, 100 MB / 1 h files, 14 days, 50 GB) | `pcap\capture-*.pcap` |
| `goSniffer-iec104` | `sniff iec104 --quiet --signals signals.csv` | `values\iec104-*.jsonl` (one file per day, 90 days), `points-iec104.csv` |
| `goSniffer-modbus` | `sniff modbus --quiet --signals signals.csv` | `values\modbus-*.jsonl`, `points-modbus.csv` |

Each service logs its progress, summary and errors to `logs\<service>.log`.

| Parameter | Default | Meaning |
|---|---|---|
| `-Interface` | (required) | Capture interface, as for `--iface` |
| `-Protocols` | `iec104,modbus` | Value loggers to install |
| `-RecordPorts` | `2404,502` | Ports recorded by `goSniffer-record` |
| `-RotateSize`, `-RotateEvery`, `-KeepPcap`, `-MaxDisk` | `100MB`, `1h`, `14d`, `50GB` | Rotation and retention of the pcap files |
| `-KeepValues` | `90d` | Retention of the daily JSON files |
| `-IecArgs`, `-ModbusArgs` | | Extra options, e.g. `-IecArgs '--port','2404,2405'` or `-ModbusArgs '--rtu','--port','4001'` |
| `-NoRecord`, `-NoStart` | | Skip the raw recorder; install without starting |
| `-InstallDir`, `-DataDir` | `C:\Program Files\goSniffer`, `C:\ProgramData\goSniffer` | Locations |

Running the script again replaces the services with the new settings. `uninstall-services.ps1` removes them
(the data is kept; `-RemoveProgram` also deletes the program folder).

### Managing services by hand

Any command can be registered as a service. Install options go between the name and the command; relative
paths are resolved from `--workdir` (default `C:\ProgramData\goSniffer`):

```powershell
$gs = "C:\Program Files\goSniffer\104Scan.exe"
& $gs service install goSniffer-rtu-gw --start -- sniff modbus --iface "Ethernet 2" --rtu --port 4001 --quiet --signals signals.csv --json values\rtu.jsonl --rotate-every 24h --points-out points-rtu.csv
& $gs service status goSniffer-rtu-gw
& $gs service stop goSniffer-rtu-gw
& $gs service start goSniffer-rtu-gw
& $gs service uninstall goSniffer-rtu-gw
```

| `service install` option | Meaning |
|---|---|
| `--start` | Start it right away |
| `--manual` | Manual start instead of automatic (delayed) |
| `--log <file>` | Log file (default `C:\ProgramData\goSniffer\logs\<name>.log`; rotated at start beyond 20 MB) |
| `--workdir <dir>` | Working directory for relative paths |
| `--display-name`, `--description` | As shown in `services.msc` |

The services can also be stopped and started from `services.msc` or with `Stop-Service`/`Start-Service`.

### Working with the data on Windows

```powershell
cd C:\ProgramData\goSniffer
# Point table in a sortable, filterable grid
Import-Csv points-iec104.csv | Out-GridView
# Every change of one point
Get-Content values\iec104-*.jsonl | ConvertFrom-Json |
    Where-Object { $_.station -eq 1 -and $_.addr -eq 1001 } | Select-Object t, eng, value, quality
# Bad quality and rejected commands
Get-Content values\iec104-*.jsonl | ConvertFrom-Json | Where-Object { $_.quality -and $_.quality -ne 'good' }
Get-Content values\iec104-*.jsonl | ConvertFrom-Json | Where-Object { $_.command -and $_.negative }
# Decode a recorded capture again, e.g. with a newer signal map
& "C:\Program Files\goSniffer\104Scan.exe" sniff iec104 -r pcap\capture-20261205T100000Z.pcap --compact --signals signals.csv
```

In Excel, load the point table with **Data → From Text/CSV**. That reads a copy, while opening the file
directly locks it. If it is locked, the logger warns in its log, keeps logging the values, and retries the
table every 30 s. Wireshark opens the files in `pcap\` directly.

## 🛠 Running as a service (Linux)

The [`deploy/`](deploy/) folder has systemd units that run as an unprivileged dynamic user with only
`CAP_NET_RAW`/`CAP_NET_ADMIN`, and write to `/var/lib/gosniffer`:

| Unit | What it does |
|---|---|
| `gosniffer-record.service` | `record` of all IEC 104 and Modbus traffic to `/var/lib/gosniffer/pcap` |
| `gosniffer-values@iec104.service`, `gosniffer-values@modbus.service` | `sniff --quiet` with the signal map, daily JSON files in `/var/lib/gosniffer/values` and the point table `/var/lib/gosniffer/points-<protocol>.csv` |

```bash
make build
sudo make install          # binary to /usr/local/bin, units, /etc/default/gosniffer, /etc/gosniffer/signals.csv
sudoedit /etc/default/gosniffer          # IFACE, rotation and retention
sudoedit /etc/gosniffer/signals.csv      # your point list / register map
sudo systemctl daemon-reload
sudo systemctl enable --now gosniffer-record gosniffer-values@iec104 gosniffer-values@modbus
journalctl -u gosniffer-record -f        # progress every 15 minutes
```

Per-protocol options (other ports, target hosts, `--rtu`, `--udp`, IEC 104 field sizes) go in
`/etc/default/gosniffer-iec104` or `/etc/default/gosniffer-modbus` as `EXTRA_ARGS=...`.
`make install` never overwrites an existing `/etc/default/gosniffer` or signal map.

## 🧰 Makefile targets

| Target | What it does |
|---|---|
| `make` / `make all` | gofmt check, vet (Linux and Windows), Go and web tests, build |
| `make build`, `test`, `test-unit`, `race`, `cover`, `vet`, `fmt`, `tidy` | Development tasks |
| `make ui` | Builds and opens the web interface (`ARGS="--listen 127.0.0.1:9000"` to change the port) |
| `make web` | Builds the web interface from `web/` into `internal/webui/static/` (Node.js and pnpm) |
| `make web-check` | Type check (`vue-tsc`) and unit tests (`vitest`) of the web interface; part of `make all` |
| `make web-dev` | Vite dev server with hot reload, forwarding `/api` to a running `ui` (`UI_TARGET`) |
| `make demo` | Generates the demo captures in `demo/`, decodes each one, then runs `demo-values` |
| `make demo-values` | Exports the demo values with the sample signal map: JSON, point tables, raw recording |
| `make setcap` | Lets the binary capture without root (Linux capabilities) |
| `make record IFACE=eth1 DATA=/srv/gs` | Records IEC 104/Modbus traffic to `DATA/pcap` (100 MB/1 h files, 7 days, 20 GB) |
| `make watch-iec104 IFACE=eth1` / `watch-modbus` | Live view with names from `SIGNALS` |
| `make values-iec104 IFACE=eth1` / `values-modbus` | Production logger: daily JSON in `DATA/values`, point table in `DATA` |
| `make analyze PCAP=f.pcap PROTO=modbus` | Extracts the values of a capture into `DATA/analysis` |
| `make install` | Linux: installs binary, systemd units and sample configuration (`DESTDIR`, `PREFIX` supported) |
| `make windows` | Builds `104Scan.exe` for Windows (no cgo; `WIN_ARCH=arm64` for ARM) |
| `make windows-vet` | `go vet` of the Windows-only code (service, interface names); part of `make all` |
| `make dist-windows` | Builds `dist/goSniffer-windows-amd64.zip`: exe, `install-services.ps1`, `uninstall-services.ps1`, `signals.csv`, README |
| `make clean` | Removes the binaries, coverage data, `dist/`, `demo/` and the built web interface |

Variables: `IFACE` (default `eth0`), `DATA` (`data`), `SIGNALS` (`examples/signals.csv`), `PROTO` (`iec104`),
`ARGS` (extra flags, e.g. `ARGS="--rtu --port 4001"`), `PCAP_INCLUDE`/`PCAP_LIB` (see [Build](#build)).

## 🧱 Project layout

```text
cmd/                     CLI (cobra): ui, list-interfaces, sniff iec104, sniff modbus, record, service (Windows)
internal/guard           Host protection: priority, CPU and memory limits, watchdog for memory, CPU and disk
internal/webui           Web interface server: HTTP API, child-process runs, settings; embeds static/ (built from web/)
web/                     Web interface source: Vue 3 + TypeScript + Tailwind, built with Vite (make web)
internal/capture         Capture engine: packet parsing, filtering, direction, TCP events, statistics
internal/capture/live    Live capture with libpcap/Npcap (cgo on Linux/macOS; Npcap loaded at run time on Windows)
internal/tcpstream       Per-direction TCP reassembly and protocol framing
internal/iec104          APDU framing, ASDU decoding, session checks, filters
internal/modbus          MBAP framing, PDU decoding, transaction tracking, filters
internal/filter          Value/range lists used by --points, --ca, --unit, --addr...
internal/textout         Shared detail/compact formatting
internal/rotate          Rotating output files with retention (size, interval, age, count, disk)
internal/recorder        Raw pcap recording: record loop and the tee used by --write
internal/process         Process values: signal map, JSON Lines log, point table
internal/testutil        Synthetic pcap builder for end-to-end tests
tools/gendemo            Writes the demo captures used by `make demo`
examples/signals.csv     Sample signal map matching the demo captures
deploy/                  systemd units and /etc/default/gosniffer template (Linux)
deploy/windows/          install-services.ps1 / uninstall-services.ps1 (Windows services)
Makefile                 Build, test, demo and usage-example targets
```

## 🧪 Tests

```bash
go test ./internal/...
```

The decoder, reassembly and end-to-end tests (synthetic pcaps through the whole pipeline) don't need libpcap.
Only `internal/capture/live` and `cmd` need the libpcap headers to compile.

`make demo` generates captures covering the hard cases (coalesced and split APDUs, retransmission,
lost segment, IP fragments, reordering, non-standard IEC 104 field sizes, Modbus pipelining, the same
transaction ID on two connections, split FC43 response, unanswered request, RTU over TCP, Modbus/UDP)
and runs the sniffer on each one.

## ⚠️ Limitations

* IPv6 fragments are not reassembled (IPv4 fragments are).
* RTU-over-TCP framing relies on the function code and the CRC to find frame boundaries; a stream that
  starts mid-frame resynchronises on the first frame with a valid CRC.
* Modbus/UDP and RTU have no session, so a lost datagram shows as an unanswered request.
* A segment held for reordering is released at most `--reorder-hold` late, so live output can lag by that
  much when packets are really lost and the receiver's ACK is not captured.
* Modbus values need the request: a response whose request was not captured (capture started mid-transaction)
  is shown but not logged as values, because the response does not carry the start address.
* `dev_time` is the device's time tag as text; values are keyed and ordered by capture time.
* `record --read` copies every packet of the input file (BPF port filters only apply to live capture).
