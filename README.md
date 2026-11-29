# threadwatch

Turn a $10 nRF52840 USB dongle into an always-on Thread network flight
recorder: continuous 802.15.4 packet capture with a rolling ring buffer,
plus a general library of health detectors — so that when *any* device
drops off your mesh, the evidence of why already exists.

The goal is broad Thread diagnosis — RF storms, device-internal radio
death, failed rejoins, parent/partition churn, slow link degradation,
sleepy-device starvation — not one failure mode. It grew out of a real
incident (see docs/ANALYSIS.md) but is built to answer the general
question: *why did this device go offline?*

## What it looks like

Sample data, not a real network: the real pages rendered from a made-up
household by `bin/sample-screenshots.py`.

A day: what is wrong right now, whether the recorder was listening, and
every episode, newest first.

![The day page: current problems, a coverage bar, and the day's episodes](docs/images/threadwatch-today.png)

Every device: its live role and parent, key generation, Home Assistant
availability and signal.

![The devices page: one row per address, with a device cut off two key generations behind](docs/images/threadwatch-devices.png)

## What it does

- **Continuous capture** on your Thread channel into hourly pcap files,
  keeping a rolling week (configurable). About 7 MB/hour for a 50-node
  mesh at rest; budget 30 MB/hour for storms.
- **A health event log** (one JSON-lines file per day) fed by several detectors:
  - devices going quiet / returning (a quiet without a rejoin points at the
    device rather than the radio);
  - foreign-PAN frames and join-scan bursts;
  - traffic floods and phase-locked periodicity (the storm signature);
  - MAC retransmission-rate elevation, attributed to the sender and target;
  - slow link degradation: a device still talking but heard well below
    its usual level, the precursor of a silence with no rejoin;
  - sleepy-device starvation: a child polling a parent that no longer
    answers, which never shows up as a silence;
  - key generations: every advance of the network key sequence is
    recorded, with its origin candidates and a census of who followed,
    and a device left two or more generations behind its parent is paged,
    because its frames are being dropped while its polls are still
    acknowledged, so it looks alive to everything else;
  - Home Assistant availability (opt-in): a device HA marks unavailable
    is paged with the radio evidence for why, and several dropping
    together are one critical burst with a snapshot.
  A daily summary event (frames, devices heard, quiet and unknown ones,
  who is behind on the key, event counts) says the recorder is still
  watching.
  Per-device RSSI trend, ACK-success rate and poll cadence are tracked too
  and printed by `threadwatch device`, not logged as events.
  Warning/critical events go to any number of alert sinks (plain HTTP with
  headers and a body template, or a local command), so Home Assistant,
  ntfy, Gotify, Discord and friends all work; heartbeats let Gatus,
  Healthchecks.io or Uptime Kuma page when the recorder itself dies
  (docs/ALERTING.md).
- **`threadwatch device <device>`** — reconstructs one device's story from
  the ring: hour-by-hour cadence, RSSI, ACKs, the recorder's own RSSI
  range, ACK rate and median poll interval for the device, the key
  generations it sent under (first and last frame under each, so a device
  stranded by a rotation shows it), silences, and
  rejoin attempts. This is the "why did X go offline"
  command; `--hours 6` reads only the recent ring files, which on a Pi is
  the difference between seconds and minutes, `--pcap file` reads one
  file instead of the ring (a capture from elsewhere), and `--snapshot
  name` reads a saved snapshot whole, with the names and the event log
  saved in it. Each silence says how much of it the recorder was not
  listening for. The device's episodes from
  the event log (kept long after the packets roll off) follow, so a
  repeat offender shows as one.
- **Device tracking without a controller** — including HomeKit-only
  Thread devices that never appear in Home Assistant. `threadwatch
  devices` lists quiet devices and unknown addresses to label. "Quiet"
  means one thing everywhere (the alert, the listing, the review pages):
  the recorder heard nothing from the device for `[quiet] silence_s` (30
  min by default) while it was itself up and listening, and nothing else
  proved it alive for as long: a parent answering the device's keep-alive,
  or its radio acknowledging a frame, holds the report until that evidence
  is as old as the silence, and the event then says how long it lasted (a
  device out of the recorder's earshot, or a radio that outlived its
  firmware). Apple hubs,
  which take a new Thread address on every reboot, are followed over
  mDNS and keep their names without anyone editing the inventory.
- **Decryption** (`docs/CREDENTIALS.md`): the recorder needs the Thread
  network key and does not start without it. It decrypts MLE and 6LoWPAN
  on the fly, which is where sleepy devices' identities, rejoin attempts,
  poll starvation, the partition and its leader, and SRP-based
  auto-naming live. The pcaps are stored exactly as received, so the key
  is applied on read and payloads at rest stay encrypted.
- **Snapshots**: `threadwatch snapshot my-label` saves the ring
  buffer before it rolls over, with the inventory, the configuration
  (secrets blanked), the state files, the event log and a manifest, so
  the snapshot reads on its own months later, and with `[ha_logs]` on,
  the Home Assistant OTBR and Matter Server logs for the same window,
  copied after the ring is safe; with `snapshot_on_critical`
  in config.toml the recorder does it by itself whenever an event of
  `critical` severity fires (the phase-locked storm is the only one
  today), at most once per six hours. `threadwatch
  snapshots` lists and deletes them; `replay --snapshot` and `device
  --snapshot` read one whole. What a snapshot holds and how to analyse
  one is in docs/ANALYSIS.md.
- **Offline analysis**: `threadwatch replay file.pcap` runs the whole
  pipeline over any capture, and over several files or a directory of
  them as one run, so what spans an hourly boundary is judged once;
  pcaps also open in Wireshark (see docs/ANALYSIS.md for a filter
  cookbook and the storm case study).

## What it deliberately does not do

- **No key in the pcaps.** Frames are written exactly as received and
  decrypted on read. The network key lives in one owner-only file on the
  capture host and is never logged or written anywhere else.
- **No controller dependency.** Home Assistant integration is an
  optional bonus (docs/HOME-ASSISTANT.md), not a requirement.

## Hardware

- Nordic nRF52840 Dongle (PCA10059) — the radio. One is enough. A second
  one on a USB extension elsewhere in the house widens what the recorder
  hears: frames both dongles hear are judged once, with each dongle's
  reception kept, and a device only one of them hears is still heard
  (`SETUP.md`, "A second dongle"; `[record] radios` in
  `config/config.example.toml`).
- Any always-on Linux box for the recorder: a Raspberry Pi 4 is plenty, so
  is a NAS or mini PC via Docker (docs/DOCKER.md); macOS works for
  portable/desk use.
- Placement matters: put the dongle near your border router so captures
  reflect what *its* radio hears. A short extension away from the host
  helps too: a Pi 4's USB 3 controller radiates in the 2.4 GHz band.

## Quick start

1. `SETUP.md` — flash the dongle with the sniffer firmware, once, from
   the recorder host itself or any 64-bit Linux or Mac machine (or with
   Nordic's Programmer app anywhere).
2. `INSTALL.md` — set up the recorder host: clone, one setup script
   (which creates `config/config.toml` from the example), systemd
   units; Docker and Raspberry-Pi-from-scratch variants included.
3. Set your channel in `config/config.toml`, and create
   `config/credentials.toml` with the Thread network key
   (`docs/CREDENTIALS.md`; with Home Assistant, `bin/threadwatch import
   --write` writes it and seeds `config/devices.json` with your device
   names). The recorder does not start without the key.
4. `bin/threadwatch doctor` says whether the box is fit to record.
5. `sudo systemctl restart threadwatch` — the setup script in step 2
   already enabled and started it; this picks up the key from step 3.
   `bin/threadwatch status` says it is recording. (To watch the recorder
   start by hand, `sudo systemctl stop threadwatch` first: one recorder
   per host, or the second one pages the household for silences the first
   is already hearing. docs/OPERATIONS.md.)
6. `http://127.0.0.1:8080/` on the recorder host reads the event log back
   day by day (`threadwatch-web.service`, installed in step 2;
   docs/REVIEW.md). The pages have no authentication, so they listen on
   loopback: reach them from your laptop over `ssh -L
   8080:127.0.0.1:8080 user@host`, or set `[web] bind = "0.0.0.0"` in
   config.toml to serve the LAN.
7. When something feels wrong: `bin/threadwatch status`, and
   `bin/threadwatch snapshot` before the evidence rolls off
   (docs/OPERATIONS.md: logs, restarts, what every doctor line means).

"Is the host running the code I pushed?" is
`bin/threadwatch --version`, which prints the version and the git commit
of the checkout it runs from. `doctor`'s `version` line adds when the
unit started, and `status`, `/status` and `/api/status` carry the pair
the running daemon was built from, which is the one that answers the
question after a deploy that may not have landed. The commit comes from
the checkout's `.git`, or from a `REVISION` file where there is none:
`bin/push-to-host.sh` writes one on the recorder, and a Docker image
needs `REVISION=$(git rev-parse --short HEAD)` on the build
(docs/DOCKER.md, "Update") -- built without it, the image reports the
version and no commit.

## Naming devices (the human-readable problem)

802.15.4 frames carry extended addresses, not names, and Thread devices
use randomized addresses (Apple TVs rotate them over time — record every
address you've seen per device, the inventory format supports it).
`threadwatch devices` surfaces unknown addresses with how well the
sniffer hears them and first/last-seen times (its quiet list is what the
recorder has announced; `--quiet-minutes 90` lists instead every device
silent that long on the wall clock, a different question, useful for a
table no recorder is judging); identify a
device by power-cycling it and watching which address disappears and
returns, then name it:

    bin/threadwatch name 66417fe110ed6950 "Office Air Quality"
    bin/threadwatch devices --suggest   # ready-to-paste entries for every unknown
    bin/threadwatch hold "Fence Motion" 2h   # a known flapper: warn after two hours, not 30 min
    bin/threadwatch mute "Garden Sensor"          # log its silences, never page them

`name` appends to `config/devices.json` (an existing name gains the
address, which is how a rotation is recorded: from then on the device is
judged quiet only when every address that entry lists has gone silent, so
the one it left does not page on its own, and each address unheard since
the newest one began is retired to it on the devices page and in the key
census; taking an address out of the entry again gives back any row that
was retired to it); `--suggest` prefills names
from SRP hostnames, and flags an unknown
address that appeared just as a named device's last address fell silent
as probably that device's new address, with the `name` line to run. If
Home Assistant is your Thread controller, `threadwatch import` fills
devices.json from it and from the LAN's border routers, and
credentials.toml too (docs/HOME-ASSISTANT.md).

A device factory reset and re-added comes back as a new Matter node at a
new address. With `[ha_availability]` on, the recorder matches it to its
entry by its Home Assistant name, names the new address and retires the
old one (`device_address_changed`, reason `readded`), with the `name`
line that confirms it in devices.json. The unnamed addresses that joined
in the hour before it are listed in the same event as possible earlier
attempts, each with its `name` line; naming one relabels its past rows,
visits included. Give it its entry's name in Home
Assistant as you add it: a device left under the vendor's default name
matches no entry, and is reported as `ha_device_unlisted` instead.

### devices.json

`config/devices.json` is a JSON list of entries, one per device
(`config/devices.example.json` shows two). The fields the recorder honours:

| field | required | meaning |
| --- | --- | --- |
| `name` | yes | the human name; every page, report and alert uses it. Blank leaves the addresses in the unknown list |
| `extendedAddress` | one of the two | one 16-hex-digit 802.15.4 extended address (`66417FE110ED6950`; case and colons are ignored) |
| `extendedAddresses` | one of the two | a list of them, for a device that has had several. Both fields may be present; every address named is this device |
| `model` | no | free text (`threadwatch import` fills it from Home Assistant or mDNS) |
| `note` | no | free text for the person editing the file |
| `borderRouter` | no | the mDNS hostname of a border router (`appletv-library.local`), so a new address announced under that hostname is named from this entry without an edit (docs/HOME-ASSISTANT.md) |
| `hold_s` | no | seconds, more than 0: this device's own hold before a warning, replacing `[quiet] silence_s` for `device_quiet` and `[ha_availability] hold_s` for `ha_unavailable`; for a device that drops out on its own for a while and comes back (`threadwatch hold NAME 2h`, `--clear` to remove) |
| `mute` | no | `true`: the device's own trouble (`device_quiet`, `ha_unavailable`, `poll_starvation`, `rssi_degradation`, `reboots_climbing`) is a notice, logged and never paged, and it never counts toward a burst; `key_lag`, `frame_counter_mismatch`, `srp_refused` and `poll_unserved` still page (`threadwatch mute NAME`, `--off` to lift) |

Anything else is ignored, so a file produced by another tool loads as
long as it has names and addresses. What a device is doing on the mesh
(router, child, leader, parent) is learned from traffic and never read
from here; `hold_s` and `mute` are the one kind of thing that is read
from here and nowhere else, a person's judgement of a device that no
traffic can supply. Nothing Home Assistant-specific lives here either:
the availability check links HA's devices to these entries by address at
runtime (docs/HOME-ASSISTANT.md). The rules when the file is not quite right: an address that is
not 16 hex digits is dropped with a journal line and the rest of the
entry stands; a `hold_s` or `mute` of the wrong type is ignored the same
way, and the entry keeps the defaults; an entry that is not an object is skipped; a file that is
not a list, or not valid JSON, is ignored whole, with a journal line and
a `FAIL` from `threadwatch doctor`, and every device is unknown until it
is fixed. One address may belong to one entry: `name` refuses to move an
address already listed under another name, which is an edit for you to
make. The recorder reads the file again within a minute of any change
(`name`, `hold`, `mute`, `import --write`, a hand edit), with no restart,
and logs `inventory_reloaded` when it does; a save that reads as no
entries at all is not taken over the inventory it has, and
`inventory_rejected` says so.

`config/devices.json.lock` appears beside it. It is an empty file
`name` and `import` hold with flock so two edits queue instead of one
overwriting the other. It is not a crash artefact, and it stays there
between runs.

### visitors.json

Phones and tablets with a Thread radio join the mesh for a few minutes
to reach a HomeKit accessory and leave; the recorder files each such
stay as a visit (`visitor_left`, docs/ALERTING.md) rather than a silence,
and they keep their extended address, so the same phone is recognised
on every visit. To call one by name, put it in `config/visitors.json`,
the same shape as devices.json (`config/visitors.example.json` shows two):

    bin/threadwatch name-visitor 4f2a9c3e7b1d6085 "Sam's iPhone"

Never in devices.json: an inventory entry makes an address a device
whose silence pages a warning, and a phone leaving is not a failure. The
label changes what the pages, the daily summary and the visit records
call the address, and lifts the 5-minute limit: an unlabelled address
that stays longer pages as a possible device when it goes, a labelled
one is a visit however long it stays (a Mac's HomeKit daemon can sit on
the mesh for most of an hour while the hubs restart). `[visitors] file` in config.toml moves the
file; the web pages read it on every request, and the recorder within
a minute of a change.

## Developing

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # pyserial, cryptography, tomli-w
.venv/bin/pip install -r requirements-dev.txt                        # ruff, pinned to the version CI runs
.venv/bin/python3 -m unittest discover -t . -s tests -v                # the suite; under a minute, slower on a Pi
.venv/bin/python3 -m unittest tests.test_pipeline                      # one module
.venv/bin/ruff check .                                                 # the other half of CI
```

Both are the commands CI runs, spelled the same way, so a local pass
means what a CI pass means. `-t .` is the form CI uses: it names the
modules `tests.test_x` and imports the `tests` package first, which is
where the mDNS guard that keeps the suite off the LAN is installed
(`tests/no_lan.py`). `ruff` lives in `requirements-dev.txt` rather than
`requirements.txt` so the Pi never installs it, and is pinned exactly
there so a ruff release cannot turn `main` red on its own -- which also
means an unpinned local ruff can disagree with CI.

Python 3.11 and 3.12 are supported (3.11 is what Debian bookworm ships
on the Pi; `tomllib` is why nothing older works). CI runs the suite on
both, runs `ruff check .` once, and builds the Docker image on every push
and pull request (`.github/workflows/tests.yml`); a change is done when
all three pass there.
Tests are plain `unittest`, one file per module, and build their frames
and state in temporary directories, so they need no dongle, no network
and no secrets.

The module boundaries are the layout below, and one invariant holds
them together: there is a single per-frame `Pipeline` (pipeline.py) and
`record`, `replay` and `device` all run it. The recorder runs it live, with
the event log and the sinks; the two analysis commands run it with
`ephemeral=True`, which starts from an empty last-seen table, persists
nothing to `data/state`, browses no mDNS, saves nothing and sends to no
sink (events collect in memory). A detector or a decoder is written once
and behaves the same in all three, and an analysis command can never
touch the live recorder's state. Keep that: a new detector goes in the
pipeline, not in a command; anything that writes state or talks to the
outside checks `ephemeral` first.

Nordic's sniffer module under `vendor/` is upstream code with a small
local patch surface, and the suite does cover that surface. Every change
is marked `# threadwatch local change` in the file; today they are the
serial reader's, and they exist because a flight recorder that drops
frames without counting them cannot tell you it did: a garbled serial
line becomes a counted `ParseFailure` instead of being swallowed by a
bare `except`, a disconnected dongle ends the reader instead of
spinning on the failing read, the raw bytes of a garbled line or of a
frame whose dongle time went backwards go to the journal (at most one of
each a minute), so a bad stamp can be traced to its line, the packet
pattern refuses a line the firmware could not have printed (the time
must end it; time, PSDU length, RSSI and LQI in range), a frame with
the driver's "no timestamp" (time 0) goes on as it is for the recorder
to set aside (dropped only as a run's first frame), a
stamp the pcap record cannot hold costs one frame rather than the
capture, and the first 1000 frames of a run are checked against their
FCS once. `VendoredSnifferTest` in `tests/test_record.py` covers each. On a vendor refresh, take the upstream file, `grep -n
"threadwatch local change"` the old one, reapply each, and run that test
-- it fails if a reapplied change was missed.

Commit messages say what the change does for the reader of the code, not
what was typed; the docs are part of the change (every command, flag and
default in them is checked against `--help` and the source).

## Repository layout

    threadwatch/   the Python package
      pcap.py      classic-pcap I/O + 802.15.4 MAC header parsing
      pipeline.py  the shared per-frame health pipeline (detectors, stats)
      detect.py    flood / phase-lock storm detector
      link.py      slow link degradation (rssi_degradation)
      crypto.py    Thread decryption (MLE, 6LoWPAN, SRP names)
      events.py    append-only event log, one file per day
      review.py    events -> episodes, day index, device summaries
      web.py       read-only review pages (threadwatch serve)
      alerts.py    alert sinks (http/command/ntfy preset) + heartbeats
      httpclient.py the no-redirect HTTP opener and the URL/text redaction every credentialed call uses
      names.py     address->name inventory, last-seen tracking
      mdns.py      border routers over mDNS (threadwatch border-routers)
      ha.py        Home Assistant websocket client (names, network key)
      importer.py  threadwatch import: devices.json + credentials.toml from HA and mDNS
      otbr.py      archived OTBR evidence and optional read-only SSH inventory
      snapshot.py  ring buffer -> snapshot (threadwatch snapshot, snapshot_on_critical)
      halogs.py    the Home Assistant add-on logs (OTBR, Matter Server) copied into each snapshot
      haavail.py   the Home Assistant availability poll and its episodes
      hacause.py   why HA lost a device, from the radio evidence (one pure function)
      device.py    per-device history reconstruction (threadwatch device)
      doctor.py    preflight checks (threadwatch doctor)
      config.py    config.toml loading
      record.py    the recorder (ring buffer) + replay
      cli.py       command-line interface
    tests/         unittest suite (python3 -m unittest discover -t . -s tests)
    vendor/        Nordic's sniffer extcap module (BSD; local changes marked
                   "threadwatch local change", covered by tests/test_record.py)
    firmware/      sniffer firmware hex + prebuilt DFU package
    bin/           threadwatch CLI shim, flash-dongle.sh, setup-host.sh (host install),
                   push-to-host.sh (deploy a checkout to the recorder),
                   sample-screenshots.py (the images in this README)
    systemd/       service unit templates (record, web review)
    Dockerfile, compose.yaml   the container alternative (docs/DOCKER.md)
    config/        examples for config.toml, devices.json, alerts.env, ha.env
    docs/          analysis cookbook, alerting, credentials, Docker, Home Assistant, operations, review pages
    .github/       CI: the test suite and a Docker build on push and pull request
