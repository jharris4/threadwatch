"""Read-only review pages: what happened on a day, what a device has done.

Standard library only, server-rendered HTML, no JavaScript required. Runs
as its own process (``threadwatch serve``) reading the state directory, so it
can never affect capture. No authentication: LAN or your own proxy.
"""

from __future__ import annotations

import html
import json
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import keyfacts
from .events import DAY_RE, day_bounds, day_of, next_day, prev_day
from .names import AmbiguousName, DeviceNames, LastSeen, VisitorNames, key_standing, load_names, load_visitor_names
from .review import (
    DEVICE_FILTERS,
    DEVICE_HISTORY_DAYS,
    DEVICE_SORTS,
    SEVERITY_RANK,
    coverage,
    coverage_since,
    day_episodes,
    day_index,
    days_available,
    device_rows,
    devices_history,
    dominant_pan,
    episode_blind_s,
    fmt_bytes,
    fmt_duration,
    live_address,
    now_card,
    recording_for_day,
    select_devices,
    snapshots,
    sort_direction,
    status_state,
    storage,
    today,
    visitor_rows,
)

REFRESH_S = 60   # today's page reloads itself this often

CSS = """
:root{--bg:#fff;--fg:#1c1c1e;--muted:#6b6b70;--line:#e3e3e6;--card:#f6f6f8;
 --info:#8a8a90;--notice:#2f7bd6;--warning:#d08700;--critical:#d03a2f;--ok:#2e9e5b;--link:#1f5fbf}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--fg:#ececf0;--muted:#9a9aa2;--line:#2c2c31;
 --card:#1d1d21;--info:#77777e;--notice:#5b9cf0;--warning:#e6a23c;--critical:#ef5b50;--ok:#4cc27a;--link:#7fb0f5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
 font:15px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;flex-wrap:wrap;gap:.6em 1.4em;align-items:baseline;padding:.8em 1.2em;
 border-bottom:1px solid var(--line)}header .brand{font-weight:650;font-size:1.05em}
header .status{color:var(--muted);font-size:.92em}header .status b{color:var(--fg);font-weight:600}
main{max-width:1100px;margin:0 auto;padding:1em 1.2em 3em}
h1{font-size:1.35em;margin:.4em 0 .5em}h2{font-size:1.05em;margin:1.4em 0 .5em;color:var(--muted);
 text-transform:uppercase;letter-spacing:.04em}
.daynav{display:flex;gap:1em;align-items:center;flex-wrap:wrap;margin:.2em 0 .8em}
.strip{display:flex;gap:.3em;flex-wrap:wrap;margin:.4em 0 1em}
.strip a{display:block;min-width:3.3em;padding:.25em .4em;border:1px solid var(--line);border-radius:6px;
 text-align:center;font-size:.8em;color:var(--fg);background:var(--card)}
.strip a.cur{border-color:var(--link);box-shadow:inset 0 0 0 1px var(--link)}
.strip a small{display:block;color:var(--muted)}
.strip a .w{color:var(--warning)}.strip a .c{color:var(--critical)}
.cov{position:relative;height:14px;border:1px solid var(--line);border-radius:4px;background:var(--card);
 overflow:hidden;margin:.3em 0 .15em}
.cov div{position:absolute;top:0;bottom:0}.cov .on{background:var(--ok);opacity:.45}
.cov .blind{background:var(--critical)}.cov .uncertain{background:var(--warning)}
.covh{display:flex;justify-content:space-between;font-size:.72em;color:var(--muted);margin:0 0 .3em}
.covl{font-size:.88em;margin:0 0 .8em}.covl li{margin:.1em 0}.covl ul{margin:.2em 0 0 1.2em;padding:0}
table{border-collapse:collapse;width:100%;font-size:.94em}
table.facts th{width:11em;text-transform:none;letter-spacing:0;font-size:.94em}
table.keys{width:auto;margin-top:.5em}table.keys th{width:auto;text-transform:uppercase;font-size:.8em}
table.keys td,table.keys th{padding:.3em 1.2em .3em 0}
th,td{text-align:left;padding:.45em .6em;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:.85em;text-transform:uppercase;letter-spacing:.03em}
td.t{white-space:nowrap;color:var(--muted);font-variant-numeric:tabular-nums}
td.t small{display:block;font-size:.75em;line-height:1.1;opacity:.85}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.sev{display:inline-block;min-width:5.2em;padding:.05em .5em;border-radius:999px;font-size:.78em;
 font-weight:600;text-align:center;color:#fff;background:var(--info)}
.sev.notice{background:var(--notice)}.sev.warning{background:var(--warning)}.sev.critical{background:var(--critical)}
.muted{color:var(--muted)}.ok{color:var(--ok)}.bad{color:var(--critical)}.warn{color:var(--warning)}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.7em .9em;margin:.6em 0}
.card .k{color:var(--muted);font-size:.85em;text-transform:uppercase;letter-spacing:.03em;margin-right:.4em}
.card .sep{color:var(--line);margin:0 .5em}
.filters{display:flex;gap:.4em 1.2em;flex-wrap:wrap;margin:.3em 0 .8em;font-size:.9em}
th a.sort{color:inherit;text-decoration:none}th a.sort.cur{color:var(--fg)}
.filters span.k{color:var(--muted)}.filters a.cur{font-weight:650;color:var(--fg);text-decoration:underline}
details{margin:1em 0}summary{cursor:pointer;color:var(--muted)}
pre{font-size:.8em;overflow-x:auto;background:var(--card);padding:.6em;border-radius:6px}
.empty{color:var(--muted);padding:1em 0}
@media(max-width:640px){table.events{display:block}
 table.events tbody{display:grid;grid-template-columns:auto auto minmax(0,1fr)}
 table.events tr{display:grid;grid-column:1/-1;grid-template-columns:subgrid;border-bottom:1px solid var(--line)}
 table.events th,table.events td{border-bottom:none}
 table.events td.detail{grid-column:1/-1;padding-top:0;color:var(--muted)}
 table.events th.detail,table.events td.detail:empty{display:none}}
"""


# Plain-language meaning of each episode kind: the help page, and the
# tooltip on every row.
LEGEND = [
    ("quiet", "Device quiet / returned",
     "The recorder heard nothing from the device for longer than the quiet window (30 min by "
     "default, [quiet] silence_s in config.toml), then later heard it again. One row, with the real duration "
     "measured from the device's last frame. 'Still quiet' means it has not come back. A warning "
     "when the sniffer hears the device well; only a notice when its signal is marginal, because "
     "a device at the edge of the sniffer's range fades in and out without anything being wrong, "
     "and when an address nobody named was heard for under 5 minutes, because a phone or tablet "
     "joins the mesh for seconds to reach a HomeKit accessory and leaves."),
    ("link", "Signal down / recovered",
     "The device is still talking, but the sniffer hears it well below its usual level: more "
     "than 8 dB under its daily reference for 30 minutes (set in [link] in config.toml). A "
     "device that moved, a door or appliance now in the way, a failing antenna, or interference "
     "near it. Notice, logged only. A silence without a rejoin attempt often follows; a drop "
     "that lasts a day becomes the new normal."),
    ("unserved", "Polls acknowledged, nothing delivered / delivering again",
     "A sleepy end device polls its parent, the parent's radio acknowledges with data pending, and no "
     "frame follows, ten polls in a row over at least a minute, after its polls used to be served. The "
     "radio answers from its own table before the poll reaches the parent's stack, and the stack is "
     "dropping it: the child is two or more key generations behind (a key_lag row says so), it advertised "
     "a frame counter above the ones it sends with (a frame_counter_mismatch row says so), or the parent's "
     "stack has hung behind a live radio. The device looks alive here and Home Assistant loses it. Logged "
     "at notice when it starts, warning if still going ten minutes later ([polls] confirm_s)."),
    ("starved", "Polls unanswered / answered again",
     "A sleepy end device keeps polling its parent and nothing acknowledges it, after its polls "
     "used to be answered (credentials needed: polls carry a short address). Its parent died or "
     "the link to it broke, and the device has not noticed: it looks alive, never goes quiet, and "
     "delivers nothing until it gives up and rejoins. Logged at notice when it starts, warning "
     "if the polls are still unanswered ten minutes later ([polls] confirm_s). If the device just moved to a "
     "parent the sniffer cannot hear, the acknowledgements are missing at the sniffer, not on air: "
     "a rejoin row just before this one says so."),
    ("ha_unavailable", "Unavailable in Home Assistant / available again",
     "Home Assistant marked the device unavailable and it stayed so for its hold (10 min by default, "
     "[ha_availability] hold_s, or the device's own hold_s in devices.json). The row "
     "carries the recorder's radio evidence for why: cut off by a key change, polling a parent that "
     "no longer answers, gone silent before HA lost it, or radio fine and the fault on the Matter or "
     "HA side. A warning, or a notice when the device is muted, part of a burst, flapping, or was "
     "already down when the recorder started. Only Matter-over-Thread devices HA knows are covered."),
    ("ha_burst", "Several devices unavailable together",
     "Three or more devices ([ha_availability] burst_devices) went unavailable in Home Assistant within "
     "ten minutes and the newest stayed so for two: a network problem, not one device. Critical, with "
     "the automatic snapshot; the members' own rows are notices. When most mapped devices drop at once "
     "while the recorder still hears them, the row says HA or the Matter Server, not the mesh."),
    ("device_rotation", "Device took a new address",
     "A device came back under a new extended address (a reboot after a firmware update can do this) and "
     "registered the same Matter service names the old address held, or Home Assistant's node diagnostics "
     "report the new address for it. A device factory reset and re-added in Home Assistant under its "
     "entry's name is the same (reason: readded), and its row lists the unnamed addresses that joined "
     "in the hour before as possible earlier attempts, each with the command that names it. The new "
     "address takes the device's name, the old one is retired rather than reported quiet, and the row "
     "carries the threadwatch name command that confirms it in devices.json. A notice, once per "
     "rotation."),
    ("ha_device_unlisted", "Home Assistant device not in devices.json",
     "Home Assistant reports a Matter node at an address devices.json does not list, under a name no "
     "entry has. Often a device re-added after a factory reset that kept the vendor's default name in "
     "Home Assistant: rename it there, or run the threadwatch name command the row carries. A notice, "
     "once per address per run."),
    ("inventory_reloaded", "Inventory read again",
     "devices.json or visitors.json changed (a threadwatch name, hold or mute, an import --write, a hand "
     "edit) and the recorder read it again, without a restart: from here on names, holds and mutes are "
     "the new file's. The row lists the entries that gained or lost addresses; an address an entry gained "
     "retires the older ones it lists within the same pass, and a row retired to an address the entry lost "
     "is judged again. Info, logged only."),
    ("inventory_rejected", "Inventory change not taken",
     "devices.json or visitors.json changed but could not replace the inventory the recorder has: it could "
     "not be read, or it reads as no entries (a save caught mid-write, an edit that broke the JSON, or the "
     "file emptied). The loaded entries stand until the file changes again, while the web pages show the "
     "file as it is; fix it (threadwatch doctor names the line) and the recorder reads it again."),
    ("ha_link", "Home Assistant unreachable / reachable",
     "The availability poll has failed for five minutes (Home Assistant down or restarting), or "
     "succeeds again. No device episode opens or closes meanwhile, and the first poll after is a "
     "baseline, not transitions. Notice, logged only."),
    ("key_lag", "Key generation lag / cleared",
     "The device is still transmitting under a network key two or more generations older than its "
     "parent's (or, for a router, the mesh's). OpenThread accepts frames only within one generation of "
     "its own, so every frame it sends is dropped while the radio still acknowledges its polls: it looks "
     "alive, never goes quiet and never starves, and delivers nothing. One generation behind is normal "
     "after a rotation and is never reported. Warning for a child, critical for a router, once per "
     "episode after [keys] confirm_s of fresh frames; a battery pull or power cycle forces a rejoin, which "
     "fetches the current key, and the row closes when the device is heard within a generation again."),
    ("key_rotation", "Key sequence advanced",
     "The first frame accepted under a key sequence above any heard before, and from whom. Routine "
     "(OpenThread rotates on a schedule, 28 days by default) and logged once per generation, ever. The "
     "first sender is an origin candidate, not proof: a child heard ahead of its last known parent "
     "sequence is the strongest evidence the sniffer gets, and missed traffic, an attachment or a stale "
     "parent mapping can explain it. The census an hour later says who followed; a device that misses "
     "two rotations in a row is cut off (key lag)."),
    ("key_census", "Key generation census",
     "[keys] census_delay_s after a key sequence advance: how many devices are on each generation, who is one "
     "behind (normal, and never paged), who is two or more behind (cut off), which routers trail the "
     "mesh, and who could not be judged for want of a fresh frame. Information only."),
    ("key_stranding_forecast", "Key stranding forecast",
     "The key guard forecast leaves a sleepy child two key generations behind its parent: which number, "
     "when, which children, and the battery pulls and power cycles the forecast has tested that prevent it. "
     "Warning when first forecast, when the advice changes, when the power-cycle window opens, a day and "
     "four hours before it closes, and when it was missed, held from 22:00 to 07:00 unless it cannot wait; "
     "a change that leaves the advice as it was is a notice. See Key guard forecast in docs/ALERTING.md."),
    ("key_stranding_cleared", "Key stranding no longer forecast",
     "No sleepy child is forecast two behind any more. Information only."),
    ("key_forecast_check", "Key forecast check",
     "Recorded key switches against the forecast made before them: one per new number, one for the rest of "
     "an hourly pass. Information only."),
    ("key_switch_unforecast", "Key switch not forecast",
     "A key switch taken early or with no forecast on a device whose stack is known: a boot nothing "
     "recorded, a forced update or a wrong rule. Notice, logged only."),
    ("retransmissions", "Retransmissions elevated",
     "In one minute, more than 20% of data frames were repeats (same sender and sequence number "
     "within 2 s), and more than double the recent baseline. A repeat means the sender got no "
     "acknowledgement. One sender hammering one target is a bad link between those two (notice, "
     "logged only); retries spread across many devices is channel-wide contention or "
     "interference, which is the early sign of a storm: logged at notice for the first minute, "
     "warning if the rate stays up for five ([retransmissions] confirm_s), since one minute is a "
     "microwave."),
    ("storm", "Phase-locked storm",
     "Traffic floods recurring with a stable period: the signature of the mesh-wide storm that took "
     "the network down on 2026-09-01, the whole fleet's reports converging on the hub every 80 s. "
     "The call at three periodic onsets is a warning that saves the ring and says what the surge "
     "followed (a hub re-establishing its sessions after a border router restart looks the same for "
     "a few minutes); it is critical once the floods have persisted [detect] confirm_s."),
    ("srp", "SRP registration refused",
     "A device's SRP registration (the DNS UPDATE by which it publishes its host and Matter service to "
     "the border routers' SRP server) has been refused [srp] refusals times in a row. Controllers that "
     "find the device through mDNS, Apple Home among them, lose it once its last accepted registration "
     "expires; Home Assistant keeps the address it has and may not notice. The row closes on the next "
     "accepted registration. The refusal is the server's: an Apple TV or the OTBR."),
    ("reboot", "Rebooted, reboots climbing",
     "A Matter device restarted, and why, as it told the Matter Server (read from the archived Home "
     "Assistant add-on log, so up to an hour late). Reboots less than six hours apart are one row. A "
     "power-on reboot or brown-out is a device that lost power: on a battery device a battery sagging "
     "under the radio's load, while the battery level Home Assistant shows can still read normal. A "
     "firmware update, a commanded reset, or a reboot several devices share is information only. "
     "Reboots climbing is a warning: at least five in 24 hours and three times the device's own daily "
     "average, so a device that reboots every afternoon sets its own baseline and never pages."),
    ("partition", "Partition, leader change, leader stalled",
     "The Thread mesh split, merged, or elected a new leader (credentials needed to see this). "
     "Routine after a border router reboots; a problem if it keeps happening. A leader stalled row "
     "names the leader whose router-id sequence stopped advancing: the storm follows about a minute "
     "later unless it recovers, and a partition storm row is that storm, every router briefly "
     "leading a partition of its own before the merge. A lone partition row is one router leading a "
     "partition of its own for a moment while the rest of the mesh stayed put: a device that lost its "
     "links, typically jumping key generations, and re-attached. A router set changed row is the OTBR inventory "
     "([otbr]) seeing router ids appear or vanish between two samples: promotions and demotions the "
     "air never says plainly."),
    ("rejoin", "Rejoin attempt",
     "A device sent MLE Parent Request, Child ID Request or Announce: it lost its parent or its "
     "network and is trying to get back (credentials needed). Expected after a device or router "
     "restarts; a device doing this repeatedly has a bad link to every parent it can hear."),
    ("parent_check", "Parent check",
     "A device whose parent still answers it asked one or more routers directly whether a better "
     "parent is in reach (a Parent Request addressed to them, not broadcast), then stayed or moved. "
     "The row gives the link margin each router measured on the request: how well that router hears "
     "the device, which the sniffer's own signal figures cannot tell. Information only."),
    ("first_seen", "Device first seen",
     "An address the recorder has never tracked before. Happens once per device, ever. Bursts "
     "of these mark the recorder's first start or a new way of identifying devices; a single "
     "one later is a genuinely new or newly named device, or a device at the edge of range "
     "heard for the first time."),
    ("returned", "Returned (without a matching quiet)",
     "A device came back but its quiet record predates the log."),
    ("visit", "Visitor",
     "An address not in devices.json that joined the mesh, was heard for under five minutes, and "
     "went silent: a phone or tablet with a Thread radio reaching a HomeKit accessory, not a device "
     "that failed. The row spans the visit. The address is dropped from the device table when the "
     "visit is filed, so it is never counted quiet or unnamed; the record keeps what was known "
     "(parent, frames, key generation, counters). Phones keep their address, so a later visit by "
     "the same one is counted ('visit 3'), and shows as 'visiting' until it is filed, half an hour "
     "after it leaves. A starvation or signal drop still open for the address ends with the visit."),
    ("forgotten", "Address forgotten",
     "An address not in devices.json or visitors.json, never a router, silent for [quiet] "
     "forget_unnamed_s (3 days by default): dropped from the device table so it is no longer "
     "listed quiet or unknown. Usually the address a device held before a reset or a lost fabric "
     "gave it a new one. The record keeps what was known (parent, frames, SRP host names)."),
    ("foreign_pan", "Foreign PAN",
     "Frames on this channel carrying a PAN id that is not this network's, seen repeatedly. "
     "Another Thread mesh, or a Zigbee network on the same channel. Harmless, but it competes "
     "for airtime. Devices on a foreign PAN are never reported quiet."),
    ("join_scan", "Join-scan beacons",
     "Beacon requests or beacons in a burst: something is scanning to join a network. Normal "
     "while commissioning a device; otherwise a neighbour's device or a factory-reset one."),
    ("snapshot", "Snapshot saved",
     "The recorder copied the ring buffer into a snapshot by itself, because a critical "
     "event fired and [record] snapshot_on_critical is on. One per six hours at most. A failure "
     "(disk full, usually) is logged as a warning instead."),
    ("recorder", "Recorder started / restarted",
     "The recorder itself started: how long it had not been listening (since the last frame any run "
     "heard) and how the run before ended. A stop that was asked for is information; a crash, a "
     "stall (three minutes without frames, after which the recorder leaves and the supervisor "
     "restarts it) or an end it left no note of (a power cut, a kill) is a notice. Starts minutes "
     "apart are one row: the restart loop of a host asleep or a dongle gone. The coverage bar at "
     "the top of the day is drawn from these."),
    ("radio", "Radio not plugged in / found / lost / back",
     "One of the recorder's dongles, when it has more than one ([record] radios in config.toml): "
     "not plugged in at start (a notice; the recorder runs without it and looks for it every "
     "minute), found later, lost while another radio was still hearing (a warning: it stopped "
     "delivering, or its dongle went away), or back. A device only the lost radio was hearing is "
     "not paged for the silence that follows, only noted, until another radio hears it."),
    ("clock", "Host clock jumped",
     "The host clock was stepped, usually by NTP after a boot on a Pi without a real-time clock. "
     "Forward: the time jumped over was never lived through and counts as the recorder's own "
     "blindness. Back: every stamp taken before the jump was moved back with it."),
    ("summary", "Daily summary",
     "Once a day (at [summary] hour in config.toml, 08:00 by default): frames captured in the "
     "last 24 hours, devices heard out of those tracked, who is quiet, unknown addresses still "
     "to name, devices heard marginally or with their signal down, and the day's event counts. "
     "A quiet way to know the recorder is still watching and nothing is slowly going wrong."),
    ("test", "Alert test", "A synthetic event from 'threadwatch alert-test'."),
]
LEGEND_BY_KIND = {k: one for k, _t, one in LEGEND}


def valid_day(day: str) -> bool:
    """A day the pages can show: a real date whose bounds and neighbours
    the platform's mktime can compute (not 0001-01-01 or 9999-12-31)."""
    if not DAY_RE.match(day):
        return False
    try:
        day_bounds(day)
        prev_day(day)
    except (ValueError, OverflowError):
        return False
    return True


def esc(x) -> str:
    return html.escape("" if x is None else str(x))


def hm(ts: float | None) -> str:
    return time.strftime("%H:%M", time.localtime(ts)) if ts else ""


def when(ts: float | None, day: str, stacked: bool = False) -> str:
    """HH:MM, plus the day when it is not the page's own day, so a row
    carried over from an earlier day says so. ``stacked`` puts the day on
    its own line under the time (for the narrow time column); otherwise it
    is inline, for use inside a sentence."""
    if not ts:
        return ""
    d = day_of(ts)
    if d == day:
        return hm(ts)
    label = "yesterday" if d == prev_day(day) else "tomorrow" if d == next_day(day) else d[5:]
    if stacked:
        return f'{hm(ts)}<small>{label}</small>'
    return f'{hm(ts)} <span class="muted">{label}</span>'


def ago(ts: float | None, now: float | None = None) -> str:
    if not ts:
        return "never"
    return fmt_duration((now or time.time()) - ts) + " ago"


class Site:
    """Everything the handler needs; re-reads state files on each request
    (they are small and the daemon rewrites them atomically)."""

    def __init__(self, cfg):
        self.cfg = cfg

    # ----------------------------------------------------------- data

    def status(self) -> dict:
        path = self.cfg.state_dir / "status.json"
        try:
            return json.loads(path.read_text())
        except (OSError, ValueError):
            return {}

    def names(self) -> DeviceNames:
        return load_names(self.cfg)

    def visitors(self) -> VisitorNames:
        return load_visitor_names(self.cfg)

    def visits(self) -> dict:
        """data/state/visits.json: the recorder's visit counts per address."""
        try:
            data = json.loads((self.cfg.state_dir / "visits.json").read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def visitor_table(self) -> list[dict]:
        return visitor_rows(self.visits(), self.visitors(), self.seen().table)

    def leader_router(self) -> int | None:
        part = self.status().get("partition") or {}
        return part.get("leader_router")

    def ha_availability(self) -> dict:
        # The files outlive the feature: turned off, nothing updates them,
        # and the last episodes would read as unavailable for ever.
        if not self.cfg.ha_availability_enabled:
            return {}
        from .haavail import availability_by_addr
        return availability_by_addr(self.cfg.state_dir)

    @staticmethod
    def ha_html(r: dict, now: float) -> str:
        if not r.get("ha_state"):
            return '<span class="muted">-</span>'
        if r["ha_state"] == "available":
            return '<span class="ok">available</span>'
        return (f'<span class="bad">unavailable</span> <span class="muted">since {hm(r.get("ha_since"))}'
                + (", burst" if r.get("ha_burst_id") else "") + '</span>')

    def mesh_generation(self) -> int | None:
        """The mesh's key generation as the recorder last wrote it: the
        highest a frame has decrypted under (status.json, crypto.key_sequence)."""
        value = (self.status().get("crypto") or {}).get("key_sequence")
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @staticmethod
    def generation_html(r: dict) -> str:
        """'86', or '84 <2 behind 86>' for a device behind its reference,
        with the recorder's open key-lag episode marked."""
        if r.get("generation") is None:
            return '<span class="muted">?</span>'
        text = esc(r["generation"])
        lag = r.get("lag")
        against = r.get("mesh_generation") if r.get("role") == "router" else r.get("parent_generation")
        if lag is not None and lag >= 2:
            text += f' <span class="warn">{lag} behind {esc(against)}</span>'
        elif lag == 1:
            text += f' <span class="muted">1 behind {esc(against)}</span>'
        if r.get("key_lagging"):
            text += ' <span class="bad">cut off</span>'
        # Only what is unusual goes on the list page; the device page
        # has the breakdown (key_facts_html).
        facts = r.get("key_sequences") or {}
        if facts.get("mixed"):
            text += ' <span class="warn">mixed: ' + esc(", ".join(map(str, facts["recent_sequences"]))) + '</span>'
        if facts.get("recent_rejected"):
            more = "+" if facts.get("recent_rejected_capped") else ""
            text += f' <span class="muted">{facts["recent_rejected"]}{more} rejected MIC-valid</span>'
        return text

    def keys_html(self, now: float, newest: str) -> str:
        """The status page's keys row (key_standing has the rules). One line
        in every state: problem or OK, and how many of this network's named
        devices are on each key generation, newest first. Then ``newest``,
        the newest generation heard: who sent it first, when, and who may
        have started it. Under both, when there are any, a table of the
        devices cut off and then those one behind their parent."""
        seen = self.seen()
        rows = device_rows(seen, self.names(), self.cfg.quiet_min_rssi_dbm, now,
                           leader_router=self.leader_router(), mesh_generation=self.mesh_generation(),
                           key_fresh_s=self.cfg.key_fresh_s)
        dominant = dominant_pan(seen, self.cfg.pan_id, self.cfg.state_dir)
        # The pages show whatever reading is on record; judge only fresh ones.
        standing = key_standing([
            r if r["generation_ts"] is not None and now - r["generation_ts"] <= self.cfg.key_fresh_s
            else dict(r, generation=None)
            for r in rows if r["name"] and not r.get("rotated_to")
            and (r["pan"] is None or dominant is None or r["pan"] == dominant)])
        cut, behind = standing["cut_off"], standing["one_behind"]
        state = '<span class="bad"><b>problem</b></span>' if cut else '<span class="ok"><b>OK</b></span>'
        spread = [f'{n} {"device" if n == 1 else "devices"} on {g}' if i == 0 else f'{n} on {g}'
                  for i, (g, n) in enumerate(sorted(standing["counts"].items(), reverse=True))]
        muted = []
        if standing["unjudged"]:
            muted.append(f'{standing["unjudged"]} not heard recently')
        if behind:
            muted.append(f'{len(behind)} one behind their parent')
        line = (f'{state} &middot; ' + " &middot; ".join(spread or ["no device heard recently"])
                + "".join(f' &middot; <span class="muted">{m}</span>' for m in muted)
                + f'<br><span class="muted">{newest}</span>')
        if not cut and not behind:
            return line

        def link(addr, name):
            return f'<a href="/device/{esc(addr)}">{esc(name or addr)}</a>' if addr else '<span class="muted">-</span>'

        trs = []
        for group, label in ((cut, '<span class="bad">cut off</span>'), (behind, "one behind")):
            for r in sorted(group, key=lambda r: r["name"].lower()):
                child = r["role"] == "child"
                parent = link(r["parent_addr"], r["parent"]) if child else '<span class="muted">router</span>'
                pgen = esc(r["parent_generation"]) if child and r["parent_generation"] is not None else ""
                trs.append(f'<tr><td>{link(r["addr"], r["name"])}</td><td>{label}</td>'
                           f'<td>{esc(r["generation"])}</td><td>{parent}</td><td>{pgen}</td></tr>')
        return (line + '<table class="keys"><tr><th>device</th><th>state</th><th>on</th><th>parent</th>'
                       '<th>parent on</th></tr>' + "".join(trs) + '</table>')

    @staticmethod
    def key_facts_html(facts: dict) -> str:
        """The device page's breakdown of sequence observations: the latest
        accepted MAC and MLE readings, and every retained span of
        MIC-valid frames the recorder refused (a replay, a counter that
        went backwards, or a generation older than any retained), which is
        what a device still transmitting on an old key looks like without
        opening a pcap. Empty when nothing is on record."""
        parts = []
        for layer in ("mac", "mle"):
            entry = facts.get(layer) or {}
            point = entry.get("latest")
            if point:
                stamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(point["ts"]))
                parts.append(f'{layer.upper()} {point["sequence"]} at {stamp}'
                             + (' (from the counter record)' if point.get("legacy") else ''))
            for span in entry.get("rejected") or []:
                first = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(span["first_ts"]))
                last = time.strftime('%H:%M:%S', time.localtime(span["last_ts"]))
                parts.append(f'{layer.upper()} {span["sequence"]} rejected {span["count"]} ({span["reason"]}), '
                             f'{first} to {last}')
        if facts.get("mixed"):
            parts.append('mixed recent accepted sequences: ' + ', '.join(map(str, facts["recent_sequences"])))
        return esc('; '.join(parts))

    @staticmethod
    def key_history_html(rows: list[dict]) -> str:
        """Each key the device has been on, newest first, from the accepted
        MAC and MLE spans of every address it has used, merged per key:
        '92 since 11-17 01:44:09 · 91 from 11-03 05:45:11 to 11-17 01:43:40'.
        A switch reads 'since' (or 'from') only when the old key's last frame
        is at most keyfacts.SWITCH_GAP_S before the new key's first; otherwise 'by',
        because the recorder may not have heard the device in between. The
        first key on record is always 'by'. Empty when nothing is on record."""
        spans = {}
        for row in rows:
            state = keyfacts.facts(row)
            for layer, _ in keyfacts.LAYERS:
                for s in state[layer]["accepted"]:
                    first, last = spans.get(s["sequence"], (s["first_ts"], s["last_ts"]))
                    spans[s["sequence"]] = (min(first, s["first_ts"]), max(last, s["last_ts"]))
        order = sorted(spans.items(), key=lambda item: item[1][0])

        def stamp(ts):
            return time.strftime('%m-%d %H:%M:%S', time.localtime(ts))

        parts = []
        for i, (seq, (first, last)) in enumerate(order):
            switched = i > 0 and keyfacts.switch_seen(order[i - 1][1][1], first)
            if i == len(order) - 1:
                parts.append(f'{seq} {"since" if switched else "by"} {stamp(first)}')
            else:
                parts.append(f'{seq} {"from" if switched else "by"} {stamp(first)} to {stamp(last)}')
        return " &middot; ".join(reversed(parts))

    @staticmethod
    def role_html(r: dict, now: float) -> str:
        """'leader · router 60', 'router 33', 'child of Mezzanine Air Quality',
        each with its RLOC16 and how long ago the recorder last saw it in
        use; the mapping lives in the recorder's memory and its state file,
        so it can lag a re-attach."""
        if not r.get("role"):
            return '<span class="muted">?</span>'
        if r["role"] == "router":
            text = ("<b>leader</b> &middot; " if r.get("leader") else "") + f'router {r["router_id"]}'
        elif r.get("parent_addr"):
            text = f'child of <a href="/device/{esc(r["parent_addr"])}">{esc(r["parent"])}</a>'
        else:
            text = f'child of router {r["router_id"]}'
        return f'{text} <span class="muted">{esc(r["rloc16"])}, {ago(r.get("rloc16_ts"), now)}</span>'

    def seen(self) -> LastSeen:
        return LastSeen(self.cfg.state_dir / "last-seen.json")

    # ---------------------------------------------------------- pages

    def header(self) -> str:
        st = self.status()
        now = time.time()
        # One reading of the file for the whole page (status_state): the
        # header called a daemon "capturing" that the status page's own
        # capture row called "not running", for the same status file.
        state, age = status_state(st, now)
        if state == "none":
            live = '<span class="bad">no status yet</span>'
        elif state == "dead":
            live = f'<span class="bad">capture stale</span> (status {fmt_duration(age)} old)'
        elif state == "quiet":
            live = f'<span class="warn">no frames for {fmt_duration(st["last_frame_age_s"])}</span>'
        else:
            live = '<span class="ok">capturing</span>'
        det = st.get("detector", {})
        storm = ' <span class="bad">STORM ACTIVE</span>' if det.get("storm_active") else ""
        crypto = f'{(st.get("crypto") or {}).get("mac_decrypted", 0):,} decrypted'
        return (f'<header><a class="brand" href="/">threadwatch</a>'
                f'<nav><a href="/">today</a> &nbsp; <a href="/devices">devices</a> &nbsp; '
                f'<a href="/visitors">visitors</a> &nbsp; <a href="/keys">keys</a> &nbsp; '
                f'<a href="/snapshots">snapshots</a> &nbsp; '
                f'<a href="/status">status</a> &nbsp; <a href="/help">what these mean</a></nav>'
                f'<span class="status">{live}{storm} &middot; ch {esc(st.get("channel"))} &middot; '
                f'<b>{st.get("frames_total", 0):,}</b> frames &middot; {st.get("devices_tracked", 0)} devices '
                f'&middot; {crypto} &middot; up {fmt_duration(st.get("uptime_s", 0))}</span></header>')

    def page(self, title: str, body: str, refresh: bool = False) -> str:
        meta = f'<meta http-equiv="refresh" content="{REFRESH_S}">' if refresh else ""
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                f'<meta name="viewport" content="width=device-width,initial-scale=1">{meta}'
                f'<title>{esc(title)} - threadwatch</title><style>{CSS}</style></head>'
                f'<body>{self.header()}<main>{body}</main></body></html>')

    def strip(self, current: str) -> str:
        rows = day_index(self.cfg.events_dir)[:21]
        parts = []
        for r in reversed(rows):
            cls = ' class="cur"' if r["day"] == current else ""
            counts = []
            if r["critical"]:
                counts.append(f'<span class="c">{r["critical"]}!</span>')
            if r["warning"]:
                counts.append(f'<span class="w">{r["warning"]}</span>')
            counts.append(str(r["total"]))
            parts.append(f'<a href="/day/{r["day"]}"{cls}>{r["day"][5:]}<small>{" / ".join(counts)}</small></a>')
        return f'<div class="strip">{"".join(parts)}</div>' if parts else ""

    def now_html(self, day: str, now: float) -> str:
        """The headline card: live facts on today's page, the day's summary
        on any day that has one."""
        card = now_card(self.seen(), self.names(), self.cfg.events_dir,
                        self.cfg.quiet_min_rssi_dbm, day, now, pan_id=self.cfg.pan_id,
                        state_dir=self.cfg.state_dir, visitors=self.visitors())
        out = ""
        if day == today():
            parts = []
            if card["quiet"]:
                who = ", ".join(f'<a href="/device/{esc(i["addr"])}">{esc(i["name"] or i["addr"])}</a> '
                                f'<span class="muted">({fmt_duration(i["silent_for_s"])}'
                                f'{", marginal" if i["reception"] == "marginal" else ""})</span>'
                                for i in card["quiet"])
                parts.append(f'<span class="k">quiet now</span><span class="bad">{len(card["quiet"])}</span>: {who}')
            if card["degraded"]:
                who = ", ".join(f'<a href="/device/{esc(i["addr"])}">{esc(i["name"] or i["addr"])}</a> '
                                f'<span class="muted">({esc(i["rssi_dbm"])} dBm, '
                                f'usually {esc(i["reference_dbm"])})</span>'
                                for i in card["degraded"])
                parts.append(f'<span class="k">signal down</span>{who}')
            if card.get("visiting"):
                who = ", ".join(f'<a href="/device/{esc(i["addr"])}">{esc(i["name"])}</a> '
                                f'<span class="muted">(heard {ago(i["last_seen"], now)})</span>'
                                for i in card["visiting"])
                parts.append(f'<span class="k">visiting</span>{who}')
            if card["unknown"]:
                n = len(card["unknown"])
                parts.append(f'<span class="k">unnamed</span><a href="/devices?only=unknown">'
                             f'{n} address{"es" if n != 1 else ""}</a> '
                             '<span class="muted">to add to devices.json</span>')
            if not parts:
                parts.append('<span class="k">right now</span><span class="ok">nothing quiet, nothing fading, '
                             'every address named</span>')
            out += f'<div class="card">{"<span class=sep>&middot;</span>".join(parts)}</div>'
        if card["summary"]:
            s = card["summary"]
            out += (f'<div class="card"><span class="k">daily summary</span>'
                    f'<span class="muted">{hm(s["ts"])}</span> {esc(s.get("note", ""))}</div>')
        return out

    def coverage_html(self, day: str, segs: list[dict], now: float) -> str:
        """The day as a bar: listening in green, not listening in red,
        running but hearing nothing in amber, and the rest of today
        blank; under it, one line per gap."""
        start, end = day_bounds(day)
        until = min(end, now)
        if until <= start:
            return ""
        since = coverage_since(self.cfg.events_dir)
        if since is None or since >= until:
            return ('<p class="muted">coverage: not recorded' +
                    (f' before {esc(day_of(since))}' if since is not None else " yet") + '</p>')

        def pct(ts):
            return max(0.0, min(100.0, (ts - start) / (end - start) * 100))

        bar = [f'<div class="on" style="left:0;width:{pct(until):.2f}%"></div>']
        lines = []
        for s in segs:
            a, b = pct(s["start"]), pct(s["end"])
            tip = esc(f'{hm(s["start"])}-{hm(s["end"])}: {s["note"]}')
            bar.append(f'<div class="{esc(s["state"])}" style="left:{a:.2f}%;width:{max(b - a, 0.15):.2f}%" '
                       f'title="{tip}"></div>')
            what = "not listening" if s["state"] == "blind" else "may not have heard"
            more = f', {s["count"]} starts' if s["cause"] not in ("clock_step", "down") and s["count"] > 1 else ""
            lines.append(f'<li><b>{hm(s["start"])}-{hm(s["end"])}</b> {what} '
                         f'<span class="muted">({fmt_duration(s["end"] - s["start"])}{more}): '
                         f'{esc(s["note"])}</span></li>')
        out = (f'<div class="cov">{"".join(bar)}</div>'
               f'<div class="covh"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div>')
        if lines:
            out += f'<div class="covl"><span class="k muted">coverage</span><ul>{"".join(lines)}</ul></div>'
        else:
            out += '<p class="covl muted">coverage: listening throughout</p>'
        return out

    def day_page(self, day: str, min_severity: str = "") -> str:
        now = time.time()
        floor = SEVERITY_RANK.get(min_severity)
        eps = day_episodes(self.cfg.events_dir, day, now, resolve=self.names().name, visitor=self.visitors().name)
        segs = coverage(self.cfg.events_dir, day, now, self.status())
        total = len(eps)
        if floor:
            eps = [e for e in eps if SEVERITY_RANK.get(e["severity"], 0) >= floor]
        q = f"?min={min_severity}" if floor else ""
        cap = recording_for_day(self.cfg.ring_dir, self.cfg.snapshots_dir, day)
        avail = days_available(self.cfg.events_dir)
        first = avail[0] if avail else day
        is_today = day == today()
        nav = (f'<div class="daynav"><a href="/day/{prev_day(day)}{q}">&larr; {prev_day(day)}</a>'
               f'<b>{esc(day)}</b>' + (f'<a href="/day/{next_day(day)}{q}">{next_day(day)} &rarr;</a>'
                                        if not is_today else '<span class="muted">today</span>') + '</div>')
        sev = '<div class="filters"><span class="k">show</span>' + "".join(
            f'<a href="/day/{day}{"?min=" + s if s else ""}"'
            f'{" class=cur" if (s or "") == (min_severity if floor else "") else ""}>'
            f'{label}</a>'
            for s, label in (("", "everything"), ("notice", "notice and up"), ("warning", "warning and up")))
        sev += (f' <span class="muted">{len(eps)} of {total}</span>' if floor else "") + '</div>'
        if cap["ring_files"]:
            pk = f'<span class="ok">{len(cap["ring_files"])} hourly capture files still in the ring</span>'
        else:
            pk = '<span class="muted">packets for this day are gone from the ring</span>'
        if cap["snapshots"]:
            pk += ' &middot; snapshots: ' + ", ".join(
                f'<a href="/snapshots#{esc(i)}">{esc(i)}</a>' for i in cap["snapshots"])
        rows = []
        # Newest first, as on the device and snapshots pages: today's page
        # reloads itself, and what just happened belongs at the top.
        for ep in reversed(eps):
            span = ""
            if ep["kind"] == "quiet":
                if ep["end"]:
                    span = f' <span class="muted">back {when(ep["end"], day)}</span>'
                elif ep["count"] > 1:   # announced again before it returned
                    span = f' <span class="muted">x{ep["count"]}</span>'
            elif ep["count"] > 1:
                span = f' <span class="muted">x{ep["count"]}, {when(ep["start"], day)}-{when(ep["end"], day)}</span>'
            who = ""
            if ep.get("addr") and len(ep["addr"]) == 16:   # older rejoin rows carry a short src
                who = f' <a class="muted" href="/device/{esc(ep["addr"])}">&#9656;</a>'
            blind = episode_blind_s(ep, segs, now) if ep["kind"] != "recorder" else 0
            if blind >= 60:
                span += (f' <span class="warn" title="the recorder was not listening for this much of it">'
                         f'&#9888; recorder off {fmt_duration(blind)} of this</span>')
            tip = LEGEND_BY_KIND.get(ep["kind"], "")
            if ep.get("carried_over"):
                tip = "Carried over: this began on an earlier day and was still going on this one. " + tip
            tip = esc(tip)
            rows.append(f'<tr title="{tip}"><td class="t">{when(ep["start"], day, stacked=True)}</td>'
                        f'<td><span class="sev {esc(ep["severity"])}">{esc(ep["severity"])}</span></td>'
                        f'<td>{esc(ep["title"])}{span}{who}</td>'
                        f'<td class="detail muted">{esc(ep["detail"])}</td></tr>')
        table = (f'<table class="events"><tr><th>time</th><th></th><th>what</th><th class="detail">detail</th></tr>'
                 f'{"".join(rows)}</table>' if rows else
                 f'<p class="empty">nothing at {esc(min_severity)} or above this day</p>' if floor and total else
                 '<p class="empty">nothing logged this day</p>' if day >= first else
                 '<p class="empty">before the recorder\'s first day</p>')
        raw = (f'<details><summary>raw records</summary>'
               f'<p><a href="/api/day/{esc(day)}">JSON</a></p></details>')
        live = f'<span class="muted">reloads every {REFRESH_S} s</span>' if is_today else ""
        return self.page(day, f'<h1>{esc(day)}</h1>{nav}{self.strip(day)}{self.now_html(day, now)}'
                              f'{self.coverage_html(day, segs, now)}'
                              f'<p class="muted">{pk} {live}</p>{sev}<h2>episodes</h2>{table}{raw}',
                         refresh=is_today)

    def devices_page(self, only: str = "", sort: str = "name", retired: str = "", direction: str = "") -> str:
        now = time.time()
        names = self.names()
        seen = self.seen()
        every = device_rows(seen, names, self.cfg.quiet_min_rssi_dbm, now, leader_router=self.leader_router(),
                            mesh_generation=self.mesh_generation(), key_fresh_s=self.cfg.key_fresh_s,
                            ha=self.ha_availability(),
                            visitors=self.visitors())
        dominant = dominant_pan(seen, self.cfg.pan_id, self.cfg.state_dir)
        rows = select_devices(every, dominant, only, sort, direction)
        # A retired address (a device that moved to a new one) is hidden
        # unless asked for: its row is a frozen copy of the device, a key
        # generation behind, beside the live row that carries it now.
        retired = "show" if retired == "show" else ""
        hidden = 0 if retired else sum(1 for r in rows if r.get("rotated_to"))
        if hidden:
            rows = [r for r in rows if not r.get("rotated_to")]
        show_ha = any(r.get("ha_state") for r in every)
        # With named radios: which radios hear each device, and how much of it.
        radio_labels = sorted({label for r in every for label in (r.get("heard_by") or {})})
        only = only if only in DEVICE_FILTERS else ""
        sort = sort if sort in DEVICE_SORTS else "name"
        direction = sort_direction(sort, direction)

        def href(**change) -> str:
            q = {"only": only, "sort": sort, "dir": direction, "retired": retired, **change}
            # The column's own direction and the default column go unsaid.
            if q["dir"] == sort_direction(q["sort"]):
                q["dir"] = ""
            if q["sort"] == "name":
                q["sort"] = ""
            keep = {k: v for k, v in q.items() if v}
            return "/devices" + ("?" + "&".join(f"{k}={v}" for k, v in keep.items()) if keep else "")

        def link(param, value, label, cur):
            return f'<a href="{href(**{param: value})}"{" class=cur" if cur else ""}>{label}</a>'

        def th(key: str) -> str:
            """A column header that sorts by it; on the sorted column it
            flips the direction and carries the arrow."""
            label = esc(DEVICE_SORTS[key][0])
            if key != sort:
                return f'<th><a class="sort" href="{href(sort=key, dir="")}">{label}</a></th>'
            flip = "asc" if direction == "desc" else "desc"
            arrow = "&#9650;" if direction == "asc" else "&#9660;"
            return f'<th><a class="sort cur" href="{href(dir=flip)}">{label} {arrow}</a></th>'

        filters = ('<div class="filters"><span class="k">show</span>' + link("only", "", "all", not only)
                   + "".join(link("only", k, f"{v[0]}", only == k) for k, v in DEVICE_FILTERS.items())
                   + '</div><div class="filters"><span class="k">retired addresses</span>'
                   + link("retired", "", "hide", not retired) + link("retired", "show", "show", bool(retired))
                   + '</div>')
        trs = []
        for r in rows:
            if r["pan"] is None:
                pan_html = '<span class="muted">?</span>'
            elif r["pan"] == dominant:
                pan_html = '<span class="muted">ours</span>'
            else:
                pan_html = f'<span class="warn">foreign 0x{r["pan"]:04x}</span>'
            rec = r["reception"]
            rec_html = {"good": '<span class="ok">good</span>',
                        "marginal": '<span class="warn">marginal</span>'}.get(rec, '<span class="muted">?</span>')
            silent = r["silent_for_s"]
            seen_html = f'<span class="{"bad" if silent > 1800 else ""}">{ago(r["last_seen"], now)}</span>'
            if r["name"]:
                nm = esc(r["name"])
            elif r.get("visitor"):
                nm = f'{esc(r["visitor"])} <span class="muted">visitor</span>'
            else:
                nm = '<span class="warn">unknown</span>'
            if r.get("border_router_label"):
                # A named border router needs only the tag: its mDNS instance
                # and model ("AppleTV Boiler Room (Apple BorderRouter)")
                # restate the name, and on the OTBR the model is the instance
                # name again. The full label stays where it is the only
                # identification, an unnamed address, and on the device page.
                who = "" if r["name"] else f' {esc(r["border_router_label"])}'
                nm += f' <span class="muted">border router{who}</span>'
            if r.get("rotated_to"):
                seen_html = (f'<span class="muted">retired: now <a href="/device/{esc(r["rotated_to"])}">'
                             f'{esc(r["rotated_to"])}</a></span>')
            trs.append(f'<tr><td><a href="/device/{esc(r["addr"])}">{nm}</a></td>'
                       f'<td>{self.role_html(r, now)}</td>'
                       f'<td>{self.generation_html(r)}</td>'
                       + (f'<td>{self.ha_html(r, now)}</td>' if show_ha else "")
                       + f'<td>{seen_html}</td>'
                       f'<td class="n">{esc(r["rssi_dbm"])}</td><td>{rec_html}</td>'
                       + (f'<td>{self.heard_by_html(r, radio_labels)}</td>' if radio_labels else "")
                       + f'<td class="n">{r["frames"]:,}</td><td>{pan_html}</td>'
                       f'<td class="muted"><code>{esc(r["addr"])}</code></td></tr>')
        unknown = sum(1 for r in every if r["name"] is None and not r.get("visitor"))
        note = (f'<p class="muted">{len(every)} addresses tracked'
                + (f', <span class="warn">{unknown} not in devices.json</span>' if unknown else "")
                + (f'; showing {len(rows)} ({DEVICE_FILTERS[only][0]})' if only else "")
                + (f'; {hidden} retired hidden' if hidden else "") + '.</p>'
                + self.models_html(every, names, dominant))
        table = ('<table><tr>' + th("name") + th("role") + th("gen") + (th("ha") if show_ha else "")
                 + th("last") + th("rssi") + th("reception") + ('<th>heard by</th>' if radio_labels else "")
                 + th("frames") + th("pan") + th("addr") + f'</tr>{"".join(trs)}</table>'
                 if trs else f'<p class="empty">no devices {DEVICE_FILTERS[only][0] if only else "tracked"}</p>')
        return self.page("devices", f'<h1>devices</h1>{note}{filters}{table}')

    @staticmethod
    def models_html(every: list[dict], names, dominant) -> str:
        """One row per model in devices.json with how many of that model
        are tracked and how many of them are quiet, unavailable in Home
        Assistant or marginal: the roll call that says which product line
        is failing (four ALPSTUGA monitors died in three weeks of 2026-09).
        Collapsed by default so it does not push the device table down."""
        tally: dict[str, dict] = {}
        for r in every:
            if r.get("rotated_to") or (dominant is not None and r.get("pan") not in (None, dominant)):
                continue
            model = (names.by_addr.get(r["addr"]) or {}).get("model")
            if not model:
                continue
            t = tally.setdefault(model, {"n": 0, "quiet": 0, "marginal": 0, "unavailable": 0})
            t["n"] += 1
            if r.get("quiet") or (r.get("silent_for_s") or 0) > 1800:
                t["quiet"] += 1
            if r.get("reception") == "marginal":
                t["marginal"] += 1
            if r.get("ha_state") == "unavailable":
                t["unavailable"] += 1
        if not tally:
            return ""

        def cell(n: int, cls: str = "") -> str:
            # A zero is left blank so the eye lands on the models with a problem.
            if not n:
                return '<td class="n"></td>'
            return f'<td class="n"><span class="{cls}">{n}</span></td>' if cls else f'<td class="n">{n}</td>'

        rows = []
        for model, t in sorted(tally.items(), key=lambda kv: (-kv[1]["n"], kv[0])):
            rows.append(f'<tr><td>{esc(model)}</td><td class="n">{t["n"]}</td>{cell(t["quiet"], "bad")}'
                        f'{cell(t["unavailable"], "warn")}{cell(t["marginal"])}</tr>')
        return (f'<details><summary>by model ({len(tally)})</summary>'
                f'<table><tr><th>model</th><th>tracked</th><th>quiet</th><th>unavailable in HA</th>'
                f'<th>marginal</th></tr>{"".join(rows)}</table></details>')

    @staticmethod
    def heard_by_html(r: dict, labels: list[str]) -> str:
        """Which radios hear the device: each radio's share of its frames
        and its own RSSI average, the radio hearing it best first."""
        by = r.get("heard_by") or {}
        levels = r.get("rssi_by_radio") or {}
        # Of the device's frames (each counted once), the share this radio
        # heard: the shares add up to more than 100 % when radios overlap.
        total = max(r.get("frames") or 0, 1)
        parts = []
        for label in sorted(labels, key=lambda lb: (levels.get(lb) is None, -(levels.get(lb) or 0), lb)):
            if label not in by:
                parts.append(f'<span class="muted">{esc(label)} never</span>')
                continue
            level = f' {esc(levels[label])}' if levels.get(label) is not None else ""
            parts.append(f'{esc(label)} {min(100, 100 * by[label] // total)}%{level}')
        return ", ".join(parts)

    def children_html(self, router: dict, every: list[dict], now: float) -> str:
        """A router's children: every device whose last RLOC16 hangs off
        the router id this router holds now, as device_rows maps parents.
        A child that has gone quiet stays under the parent it last used."""
        kids = [r for r in every if r["role"] == "child" and r["parent_addr"] == router["addr"]
                and not r.get("rotated_to")]
        if not kids:
            return '<h2>children</h2><p class="empty">no children seen</p>'
        trs = []
        for r in kids:
            heard = ago(r["last_seen"], now)
            trs.append(f'<tr><td><a href="/device/{esc(r["addr"])}">{esc(r["name"] or r["addr"])}</a></td>'
                       f'<td>{f"<span class=bad>quiet</span>, {heard}" if r["quiet"] else heard}</td>'
                       f'<td>{self.generation_html(r)}</td></tr>')
        return (f'<h2>children <span class="muted">{len(kids)}</span></h2><table class="keys"><tr><th>device</th>'
                f'<th>last heard</th><th>key gen</th></tr>{"".join(trs)}</table>')

    def device_page(self, target: str) -> str:
        """One device: every address it has used, what the recorder knows
        about each, and its history across all of them. ``target`` is an
        address or (part of) an inventory name."""
        now = time.time()
        names = self.names()
        try:
            addrs, name = names.resolve(target)
        except AmbiguousName as exc:
            # quote() so a '#', '?' or '%' in a name stays part of the
            # path; esc() alone would send "Lamp #1" to /device/Lamp.
            items = "".join(f'<li><a href="/device/{quote(c, safe="")}">{esc(c)}</a></li>' for c in exc.candidates)
            return self.page("which device?", f'<h1>which device?</h1><p class="muted">{esc(target)} '
                                              f'matches several names.</p><ul>{items}</ul>')
        except ValueError as exc:
            return self.page("no such device", f'<h1>no such device</h1><p class="muted">{esc(str(exc))}</p>'
                                               f'<p><a href="/devices">all devices</a></p>')
        seen = self.seen()
        from .names import reception
        primary = live_address(addrs, seen.table)
        entry = names.by_addr.get(primary, {})
        head = []
        label = self.visitors().name(primary)
        if name == primary and label:
            name = label
            head.append('visitor: named in visitors.json, not in devices.json, so its silences are visits, never pages')
        if entry.get("model"):
            head.append(esc(entry["model"]))
        if len(addrs) > 1:
            head.append(f'{len(addrs)} addresses (rotates)')
        every = device_rows(seen, names, self.cfg.quiet_min_rssi_dbm, now, leader_router=self.leader_router(),
                            mesh_generation=self.mesh_generation(), key_fresh_s=self.cfg.key_fresh_s,
                            ha=self.ha_availability())
        live = next((r for r in every if r["addr"] == primary), None)
        if live and live["role"]:
            head.append(self.role_html(live, now))
        if live and live.get("ha_state"):
            head.append(f'HA: {self.ha_html(live, now)}')
        if live and live.get("generation") is not None:
            head.append(f'key generation {self.generation_html(live)}'
                        f' <span class="muted">as of {ago(live.get("generation_ts"), now)}</span>')
            breakdown = self.key_facts_html(live.get("key_sequences") or {})
            if breakdown:
                head.append(f'sequence observations: <span class="muted">{breakdown}</span>')
        history = self.key_history_html([seen.table[a] for a in addrs if a in seen.table])
        if history:
            head.append(f'keys: {history}')
        if live and live.get("border_router_label"):
            head.append(f'border router {esc(live["border_router_label"])}, '
                        f'hostname <code>{esc(live["border_router"])}</code>'
                        ' (its address is learned from mDNS after every reboot)')
        cards = []
        for addr in sorted(addrs, key=lambda a: -(seen.table.get(a) or {}).get("last_seen", 0)):
            row = seen.table.get(addr)
            facts = []
            if row:
                rec = reception(row.get("rssi"), self.cfg.quiet_min_rssi_dbm)
                heard = ago(row.get("last_seen"), now)
                facts.append(f'<span class="bad">quiet</span>, last heard {heard}' if row.get("quiet_reported")
                             else f'last heard {heard}')
                level = f'rssi {esc(row.get("rssi"))} dBm ({rec})'
                if row.get("rssi_ref") is not None:
                    level += f', usually {esc(row.get("rssi_ref"))}'
                    if row.get("rssi_degraded"):
                        level += ' <span class="warn">signal down</span>'
                facts.append(level)
                if row.get("heard_by"):
                    facts.append("heard by " + self.heard_by_html(
                        {"heard_by": row["heard_by"], "rssi_by_radio": row.get("rssi_by_radio"),
                         "frames": row.get("frames")}, sorted(row["heard_by"])))
                facts.append(f'{row.get("frames", 0):,} frames since '
                             f'{time.strftime("%Y-%m-%d", time.localtime(row.get("first_seen", now)))}')
            cards.append(f'<div class="card"><code>{esc(addr)}</code><br>'
                         f'{" &middot; ".join(facts) if facts else "<span class=muted>never heard</span>"}</div>')
        card = (f'<p class="muted">{" &middot; ".join(head)}</p>' if head else "") + "".join(cards)
        if live and live["role"] == "router":
            card += self.children_html(live, every, now)
        eps = devices_history(self.cfg.events_dir, addrs, now)
        trs = []
        for ep in eps:
            day = time.strftime("%Y-%m-%d", time.localtime(ep["start"]))
            span = f' <span class="muted">x{ep["count"]}</span>' if ep["count"] > 1 else ""
            trs.append(f'<tr><td class="t"><a href="/day/{day}">{day}</a> {hm(ep["start"])}</td>'
                       f'<td><span class="sev {esc(ep["severity"])}">{esc(ep["severity"])}</span></td>'
                       f'<td>{esc(ep["title"])}{span}</td><td class="detail muted">{esc(ep["detail"])}</td></tr>')
        table = (f'<table class="events"><tr><th>when</th><th></th><th>what</th>'
                 f'<th class="detail">detail</th></tr>{"".join(trs)}</table>'
                 if trs else '<p class="empty">no events for this device</p>')
        window = f'<p class="muted">the last {DEVICE_HISTORY_DAYS} days; anything earlier is on its day page</p>'
        title = name if name != addrs[0] else "unknown device"
        return self.page(title, f'<h1>{esc(title)}</h1>{card}<h2>history</h2>{table}{window}'
                                f'<p><a class="muted" href="/api/device/{esc(primary)}">JSON</a></p>')

    def status_page(self) -> str:
        st = self.status()
        now = time.time()
        sto = storage(self.cfg)
        dl = []

        def row(k, v):
            dl.append(f'<tr><th>{esc(k)}</th><td>{v}</td></tr>')

        if not st:
            row("recorder", '<span class="bad">no status file: the recorder has not run here</span>')
        else:
            state, age = status_state(st, now)
            alive = state != "dead"
            row("capture", ('<span class="ok">running</span>' if alive else
                            '<span class="bad">not running</span>')
                           + f' <span class="muted">(status written {fmt_duration(age)} ago; '
                             f'every 30 s while alive)</span>')
            fa = st.get("last_frame_age_s", 0)
            row("last frame", (f'<span class="{"warn" if fa > 120 else "ok"}">{fmt_duration(fa)} ago</span>'
                               if alive else f'<span class="muted">{fmt_duration(age + fa)} ago</span>'))
            row("channel / port", f'{esc(st.get("channel"))} &middot; <code>{esc(st.get("port"))}</code>')
            radios = st.get("radios") or {}
            if len(radios) > 1 or any(r.get("label") for r in radios.values()):
                for key, r in radios.items():
                    state = r.get("state")
                    state_html = {"up": '<span class="ok">up</span>', "down": '<span class="bad">down</span>',
                                  "missing": '<span class="warn">not plugged in</span>'}.get(state, esc(state))
                    bits = [state_html]
                    if r.get("port"):
                        bits.append(f'<code>{esc(r["port"])}</code>')
                    if r.get("placement"):
                        bits.append(esc(r["placement"]))
                    if state == "up":
                        fa = r.get("last_frame_age_s")
                        if fa is not None:
                            bits.append(f'last frame <span class="{"warn" if fa > 120 else ""}">{fmt_duration(fa)}'
                                        ' ago</span>')
                        bits.append(f'{r.get("frames_total", 0):,} frames')
                    lock = r.get("lock")
                    if lock:
                        if lock.get("locked"):
                            ppm = f', drift {lock["ppm"]:+g} ppm' if lock.get("ppm") is not None else ""
                            bits.append(f'<span class="muted">clock locked: offset {lock.get("offset_ms"):+g} ms'
                                        f'{ppm}, jitter {esc(lock.get("sigma_us"))} &micro;s</span>')
                        else:
                            bits.append('<span class="muted">clock not locked to the primary yet</span>')
                    if r.get("dropped_lines"):
                        bits.append(f'<span class="warn">{r["dropped_lines"]} serial lines dropped</span>')
                    row(f"radio {esc(key)}", " &middot; ".join(bits))
            row("this run", f'{st.get("frames_total", 0):,} frames in {fmt_duration(st.get("uptime_s", 0))}, '
                            f'{st.get("devices_tracked", 0)} devices with stats')
            # null until the first frame of the run opens an hour file.
            current = st.get("current_file")
            row("current file", f'<code>{esc(Path(current).name)}</code>' if current
                                else '<span class="muted">no hour file open yet</span>')
            if st.get("version"):
                # Which code is recording. A deploy that did not land, or a
                # unit that was never restarted, shows in nothing else here.
                commit = f' <span class="muted">({esc(st["commit"])})</span>' if st.get("commit") else ""
                row("version", f'threadwatch {esc(st["version"])}{commit}')
            part = st.get("partition")
            if part:
                # "router 60" means nothing on its own: name the device that
                # holds that router id when the MLE layer has matched it.
                rid = esc(part.get("leader_router"))
                rloc = f' <span class="muted">(router id {rid}, RLOC16 {esc(part.get("leader_rloc16") or "?")})</span>'
                if part.get("leader_addr"):
                    who = (f'<a href="/device/{esc(part["leader_addr"])}">'
                           f'{esc(part.get("leader_name") or part["leader_addr"])}</a>{rloc}')
                else:
                    who = (f'router id {rid}{rloc} <span class="muted">not matched to a device yet: '
                           'the leader has not sent an MLE frame this run</span>')
                row("partition", f'{esc(part.get("id"))} &middot; leader {who}')
            al = st.get("alerts")
            if al:
                parts = [f'{al.get("delivered", 0)} delivered this run']
                if al.get("retrying"):
                    parts.append(f'<span class="warn">{al["retrying"]} retrying</span>')
                if al.get("given_up"):
                    parts.append(f'<span class="bad">{al["given_up"]} given up</span>')
                if al.get("resumed"):
                    parts.append(f'{al["resumed"]} resumed from the last run')
                row("alerts", ", ".join(parts))
            det = st.get("detector") or {}
            if det:
                storm = ('<span class="bad">STORM ACTIVE</span>' if det.get("storm_active")
                         else '<span class="ok">quiet</span>')
                extra = ", ".join(f"{esc(k)} {esc(v)}" for k, v in det.items()
                                  if k != "storm_active" and not isinstance(v, (list, dict)))
                row("storm detector", f'{storm} <span class="muted">{extra}</span>')
            keys = st.get("keys") or {}
            if keys.get("highest") is not None:
                first = keys.get("first_sender")
                who = (f'<a href="/device/{esc(first)}">{esc(self.names().name(first) or first)}</a>'
                       if first else "?")
                when = keys.get("highest_first_ts")
                suspects = [s for s in (keys.get("suspects") or []) if isinstance(s, dict) and s.get("addr")]
                suspected = ", ".join(
                    f'<a href="/device/{esc(s["addr"])}">{esc(self.names().name(s["addr"]) or s["addr"])}</a>'
                    + (" (ahead of last known parent sequence)" if s.get("evidence") == "ahead of its parent" else "")
                    for s in suspects)
                newest = (f'newest {esc(keys["highest"])}, first heard from {who}'
                          + (f' {ago(when, now)}' if when else "")
                          + (f', previously {esc(keys["previous"])}' if keys.get("previous") is not None else "")
                          + (f'; origin candidates: {suspected}' if suspected else ""))
                row("keys", self.keys_html(now, newest))
            avail = st.get("ha_availability")
            if isinstance(avail, dict):
                if not avail.get("enabled"):
                    row("HA availability", '<span class="bad">off</span>')
                else:
                    reach = ('<span class="ok">reachable</span>' if avail.get("reachable")
                             else '<span class="bad">unreachable</span>')
                    open_ = avail.get("open") or []
                    down = ", ".join(f'<a href="/device/{esc(o["addr"])}">{esc(o["name"])}</a> since '
                                     f'{hm(o["since"])}' + (" (burst)" if o.get("burst_id") else "")
                                     for o in open_ if o.get("addr"))
                    row("HA availability", f'{reach}, {avail.get("devices_mapped", 0)} devices mapped, last poll '
                                           f'{ago(avail.get("last_poll_ts"), now)}; '
                                           + (f'<span class="warn">{len(open_)} unavailable</span>: {down}' if open_
                                              else '<span class="ok">all available</span>'))
            archive = st.get("ha_logs_archive")
            if isinstance(archive, dict):
                parts = []
                for slug, a in archive.items():
                    last = a.get("last_archived")
                    text = f'{esc(slug)}: ' + (f'up to {esc(last)} UTC' if last else "nothing archived yet")
                    if a.get("pending"):
                        text += f' <span class="warn">{len(a["pending"])} pending</span>'
                    if a.get("lost_hours"):
                        text += (f' <span class="bad">{a["lost_hours"]} lost</span> '
                                 f'<span class="muted">({esc(", ".join(a["lost"]))})</span>')
                    parts.append(text)
                row("HA log archive", "; ".join(parts) or '<span class="muted">no add-ons</span>')
            cr = st.get("crypto")
            if cr:
                row("crypto", '<span class="muted">'
                              + ", ".join(f"{esc(k)} {esc(v)}" for k, v in cr.items()) + '</span>')
        span = (f' <span class="muted">({sto["ring_span"][0]} to {sto["ring_span"][1]})</span>'
                if sto["ring_span"] else "")
        rate = f', about {fmt_bytes(sto["bytes_per_hour"])}/hour' if sto.get("bytes_per_hour") else ""
        cap = f', capped at {fmt_bytes(sto["keep_bytes"])}' if sto.get("keep_bytes") else ""
        row("ring", f'{sto["ring_files"]} of {sto["keep_hours"]} hourly files, '
                    f'{fmt_bytes(sto["ring_bytes"])}{rate}{cap}{span}')
        row("snapshots", f'{fmt_bytes(sto["snapshots_bytes"])} &middot; <a href="/snapshots">list</a>')
        row("event log", fmt_bytes(sto["events_bytes"]))
        if sto.get("disk_total"):
            free = sto["disk_free"]
            need = sto["ring_needs_bytes"]
            cls = "bad" if free < max(need, 512 * 1024 * 1024) else "ok"
            row("disk", f'<span class="{cls}">{fmt_bytes(free)} free</span> of {fmt_bytes(sto["disk_total"])}'
                        + (f' <span class="muted">(a full ring needs about {fmt_bytes(need)} more)</span>'
                           if need else ""))
        row("state dir", f'<code>{esc(self.cfg.state_dir)}</code>')
        return self.page("status", f'<h1>status</h1><table class="facts">{"".join(dl)}</table>'
                                   f'<p><a class="muted" href="/api/status">JSON</a></p>')

    def snapshots_page(self) -> str:
        items = snapshots(self.cfg.snapshots_dir)
        trs = []
        for i in items:
            span = f'{i["span"][0]} to {i["span"][1]}' if i["span"] else '<span class="muted">no ring files</span>'
            extras = ["events included"] if i["events"] else []
            for f in i.get("ha_log_files") or []:
                lines = f"{f['lines']:,} lines" if isinstance(f.get("lines"), int) else "?"
                extras.append(f'<code>{esc(f["file"])}</code> {lines}'
                              + ("" if f["complete"] else ' <span class="warn">partial</span>'))
            if i.get("ha_logs") and not i.get("ha_log_files"):
                extras.append(f'<span class="warn">HA logs {esc(i["ha_logs"])}</span>')
            trs.append(f'<tr id="{esc(i["name"])}"><td class="t">'
                       f'<a href="/day/{i["day"]}">{i["day"]}</a> {hm(i["saved"])}</td>'
                       f'<td><b>{esc(i["label"])}</b></td><td>{i["pcaps"]} pcaps, {span}</td>'
                       f'<td class="n">{fmt_bytes(i["bytes"])}</td>'
                       f'<td class="muted">{"; ".join(extras)}</td></tr>')
        table = (f'<table><tr><th>saved</th><th>label</th><th>packets</th>'
                 f'<th>size</th><th></th></tr>{"".join(trs)}</table>'
                 if trs else '<p class="empty">no snapshots</p>')
        # What is kept, in as many words: an operator who reads "kept
        # forever" leaves the evidence here instead of exporting it, and
        # the automatic ones are capped.
        cap = self.cfg.keep_snapshots
        kept = ("the ones you saved by hand are kept until you delete them; the ones a critical event "
                + ("saved are kept for ever too ([record] keep_snapshots = -1)" if cap < 0 else
                   "saves are not kept at all ([record] keep_snapshots = 0)" if cap == 0 else
                   f"saves, labelled auto-*, are capped at the newest {cap} "
                   f"([record] keep_snapshots)"))
        intro = (f'<p class="muted">Snapshots of the ring buffer taken with '
                 f'<code>threadwatch snapshot &lt;label&gt;</code>, under '
                 f'<code>{esc(self.cfg.snapshots_dir)}</code>: {kept}. Open them in Wireshark or with '
                 f'<code>threadwatch device --pcap</code> / <code>replay</code>.</p>')
        return self.page("snapshots", f'<h1>snapshots</h1>{intro}{table}')

    def visitors_page(self) -> str:
        now = time.time()
        rows = self.visitor_table()
        here = sum(1 for r in rows if r["here_since"] is not None)
        visited = sum(1 for r in rows if r["visits"])

        def stamp(ts) -> str:
            if ts is None:
                return '<span class="muted">-</span>'
            return (f'<a href="/day/{day_of(ts)}">{time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))}</a> '
                    f'<span class="muted">{ago(ts, now)}</span>')

        trs = []
        for r in rows:
            nm = esc(r["name"]) if r["name"] else '<span class="muted">unlabelled</span>'
            if r["here_since"] is not None:
                now_html = (f'<span class="ok">here</span> <span class="muted">since {hm(r["here_since"])}, '
                            f'heard {ago(r["last_seen"], now)}</span>')
            else:
                now_html = '<span class="muted">away</span>'
            visits = f'{r["visits"]}' if r["visits"] else '<span class="muted">none recorded</span>'
            stayed = fmt_duration(r["last_heard_for_s"]) if r["last_heard_for_s"] is not None else ""
            trs.append(f'<tr><td><a href="/device/{esc(r["addr"])}">{nm}</a></td><td>{now_html}</td>'
                       f'<td class="n">{visits}</td><td>{stamp(r["last_visit"])}</td><td>{esc(stayed)}</td>'
                       f'<td>{stamp(r["first_visit"])}</td>'
                       f'<td class="muted"><code>{esc(r["addr"])}</code></td></tr>')
        table = ('<table><tr><th>visitor</th><th>now</th><th>visits</th><th>last visit</th><th>stayed</th>'
                 f'<th>first visit</th><th>addr</th></tr>{"".join(trs)}</table>'
                 if trs else '<p class="empty">no visitors yet</p>')
        note = (f'<p class="muted">{visited} addresses have visited'
                + (f', {here} here now' if here else "")
                + '. A visitor is an address not in devices.json heard briefly as a child, then silent: a '
                  'phone or tablet reaching a HomeKit accessory. Each visit is a <i>visit</i> row on its day '
                  'page; the recorder keeps the count and the last visit per address (the 256 most recent). '
                  'Label one with <code>threadwatch name-visitor &lt;addr&gt; "Name"</code> '
                  '(config/visitors.json), never with <code>name</code>: a named device pages when it goes '
                  'quiet, and a phone leaving is not a failure.</p>')
        return self.page("visitors", f'<h1>visitors</h1>{note}{table}')

    def keys_page(self) -> str:
        """The key guard forecast (keyforecast.py), worked out afresh from
        the key journal on each load: the next two new key numbers (each
        with the children it leaves two behind, whenever their parent takes
        it), every sleepy child left two behind its parent, each device's guard
        and rotation timer, and what it cannot forecast. Parents and who is
        sleepy (a child that polls) come from the recorder's device rows; a
        device they give no role or parent is listed, since keylog takes it
        for a router, and so is a sleepy child whose parent the forecast
        does not have (not in the inventory, or no key on record): it hears
        nobody, so it never shows as two behind, and nobody hears it, so its
        own rotations start no number. A switch at the start
        itself is shown as due now."""
        from . import keyforecast as kf
        from . import keylog
        from .haavail import load_map
        from .journal import STATE, Journal
        now = time.time()
        names = self.names()
        journal = Journal(self.cfg.state_dir / STATE)
        if journal.load_status not in ("loaded", "partial") or not journal.records:
            return self.page("keys", f'<h1>keys</h1><p class="empty">no key journal to forecast from '
                                     f'({esc(journal.load_status)})</p>')
        inventory = {e["name"] for e in names.entries if isinstance(e.get("name"), str)}
        newest = keylog.newest(device_rows(self.seen(), names, self.cfg.quiet_min_rssi_dbm, now), inventory)
        links = keylog.links(newest)
        unplaced = {n: ("never heard" if n not in newest else "no role on record") + ", so it is forecast as a router"
                    if n not in links else "a child with no parent on record, so nothing is judged against a parent"
                    + (" and its own rotations start no number" if links[n][1] else "")
                    for n in inventory if n not in links or links[n][0] is None and newest[n]["role"] == "child"}
        otbr = self.cfg.key_otbr_device
        devs = keylog.devices(journal.records, names.entries, self.cfg.key_stacks, load_map(self.cfg.state_dir),
                              links, otbr=otbr)
        fc = kf.forecast(devs, now)
        dev = {d.name: d for d in devs}
        for n, (parent, sleepy) in links.items():      # a sleepy child hears its parent only
            if sleepy and parent is not None and (parent not in fc.guards or fc.guards[parent].key is None):
                unplaced[n] = (f'a sleepy child of {esc(parent)}, which '
                               + ("is not in devices.json" if parent not in fc.guards else "has no key on record")
                               + ', so nothing is judged against a parent and its own rotations start no number')

        def stamp(ts):
            return time.strftime("%m-%d %H:%M:%S", time.localtime(ts)) if ts is not None else "-"

        def at(ts, label="due now"):    # a step or stranding at the start: the model has it happen already
            return f'<span class="warn">{label}</span>' if ts == fc.start else stamp(ts)

        def link(n):
            return f'<a href="/device/{quote(n, safe="")}">{esc(n)}</a>'

        warn = []
        if otbr is None or otbr not in inventory:
            warn.append(("<code>[keys] otbr_device</code> is not set" if otbr is None else
                         f'<code>[keys] otbr_device</code> names {esc(otbr)}, which is not in devices.json')
                        + ": the OTBR's key counter and boots from the [otbr] inventory are left out, so it "
                          "is forecast from its frames alone")
        if fc.cut:
            warn.append(f'the forecast was cut short at {stamp(fc.end)} after {len(fc.numbers)} new numbers without '
                        f'two 624 h stretches in a row with no new number, which is where it ends otherwise: '
                        f'nothing after that is forecast')
        warn += [f'{link(n)}: own rotation was due {stamp(t)} and is not on record (a boot was missed or a rule '
                 f'is wrong), so it is not fired' for n, t in fc.overdue]
        warn += [f'{link(n)}: {why}' for n, why in sorted(unplaced.items())]
        head = (f'<p class="muted">From now, {stamp(fc.start)}, to {stamp(fc.end)}, by the guard model '
                f'(keyguard.py) on the key journal ({len(journal.records):,} records, newest '
                f'{stamp(max(r["ts"] for r in journal.records))}). It cannot see forced updates, switches '
                f'carried over TREL, or boots nothing logged: each shows up later as a miss.</p>'
                + "".join(f'<p class="warn">{w}</p>' for w in warn))
        trs = [f'<tr><td class="n">{s.new}</td><td>{at(s.ts)}</td><td>{link(s.name)} <span class="muted">'
               f'{esc(s.why)}</span></td><td class="n">'
               f'{sum(x.ts == s.ts and x.new == s.new for x in fc.steps) - 1}</td>'
               f'<td class="n">{sum(x.parent_key == s.new for x in fc.stranded)}</td></tr>' for s in fc.numbers[:2]]
        numbers = ('<table class="keys"><tr><th>number</th><th>due</th><th>started by</th><th>follow at once</th>'
                   f'<th>left two behind</th></tr>{"".join(trs)}</table>' if trs
                   else '<p class="empty">no new number within the forecast</p>')
        now_steps = [s for s in fc.steps if s.ts == fc.start]
        if now_steps:
            numbers += ('<p class="muted">Due now: each hears a higher key it would take at once by the model. '
                        'One still behind a while later has not been reached yet, or a rule is wrong: ' + ", ".join(
                            f'{link(s.name)} {s.old}&rarr;{s.new}' for s in now_steps) + '</p>')
        trs = [f'<tr><td>{at(x.ts, "now")}</td><td>{link(x.name)}</td><td class="n">{x.key}</td>'
               f'<td>{link(x.parent)}</td><td class="n">{x.parent_key}</td></tr>' for x in fc.stranded]
        risk = ('<table class="keys"><tr><th>from</th><th>sleepy child</th><th>on</th><th>parent</th>'
                f'<th>parent on</th></tr>{"".join(trs)}</table>' if trs
                else '<p class="empty">no sleepy child left two behind within the forecast</p>')

        def opens(n):
            g = fc.guards[n]
            return (g.guard_open_at if g.guard == "until" else -1 if g.guard == "open" else float("inf"), n)
        trs = []
        for n in sorted(fc.guards, key=opens):
            g, d = fc.guards[n], dev[n]
            boot = g.boot or max(d.boots, key=lambda b: b.ts, default=None)
            span = (f'<small>range {stamp(boot.lo)} to {stamp(boot.hi)}</small>'
                    if boot and stamp(boot.hi) != stamp(boot.lo) else "")
            if g.guard == "until" and g.guard_open_at > now:
                guard = f'closed <span class="muted">until {stamp(g.guard_open_at)}</span>'
            elif g.guard == "until":
                guard = f'<span class="ok">open</span> <span class="muted">since {stamp(g.guard_open_at)}</span>'
            else:
                guard = '<span class="ok">open</span>' if g.guard == "open" else '<span class="muted">unknown</span>'
            rotation = stamp(g.rotation_at) + (f' <span class="muted">and {stamp(g.second_rotation_at)}</span>'
                                               if g.second_rotation_at else "")
            trs.append(f'<tr><td>{link(n)}</td><td class="n">{esc(g.key if g.key is not None else "-")}</td>'
                       f'<td>{esc(", ".join(x for x in d.stack[:2] if x))}</td>'
                       f'<td class="t">{stamp(boot.ts) if boot else "-"}{span}</td>'
                       f'<td>{guard}</td><td class="t">{rotation}</td>'
                       f'<td>{esc(g.confidence)}' + ("" if g.confidence == "normal" else
                       f'<br><span class="muted">{esc("; ".join(g.reasons))}</span>') + '</td></tr>')
        table = ('<table><tr><th>device</th><th>key</th><th>stack</th><th>last boot</th><th>guard</th>'
                 f'<th>own rotation</th><th>confidence</th></tr>{"".join(trs)}</table>')
        unknown = "".join(f'<li>{link(n)} <span class="muted">' + esc(
            "no key on record" if fc.guards[n].key is None else f'stack unknown: {dev[n].stack[2]}')
            + '</span></li>' for n in fc.unknown)
        return self.page("keys", f'<h1>keys</h1>{head}<h2>next new numbers</h2>{numbers}'
                                 f'<h2>left two behind</h2>{risk}<h2>every device, by when its guard opens</h2>'
                                 f'{table}<h2>nothing forecast</h2>'
                                 + (f'<ul>{unknown}</ul>' if unknown else '<p class="empty">none</p>'))

    def help_page(self) -> str:
        sev = ('<div class="card"><b>Severities.</b> '
               '<span class="sev info">info</span> bookkeeping &middot; '
               '<span class="sev notice">notice</span> worth a glance here, never paged &middot; '
               '<span class="sev warning">warning</span> paged to the phone &middot; '
               '<span class="sev critical">critical</span> paged, and the ring buffer is worth saving.</div>')
        items = "".join(f'<h2>{esc(title)}</h2><p>{esc(text)}</p>' for _k, title, text in LEGEND)
        conv = ('<h2>How the pages read</h2><p>Each row is an <i>episode</i>, not a log line: repeated '
                'records about the same thing are one row with a count and a time span. An episode that '
                'crosses midnight appears on both days; on the later day its time is marked '
                '<i>yesterday</i>, and a silence not yet over keeps carrying forward until the '
                'device returns. The strip of days shows how many events '
                'each day had, with warnings in amber and criticals in red. Packets are kept for a '
                'week in the ring buffer, and in a snapshot for as long as the snapshots page says; '
                'the top of a day page says '
                'which still exist. The devices page shows how well the sniffer hears each device: '
                '<i>marginal</i> means its silences are more likely fading than failure.</p>')
        return self.page("what these mean", f'<h1>What these events mean</h1>{sev}{conv}{items}')

    # ------------------------------------------------------------ json

    def api(self, path: str, query: dict):
        if path == "/api/status":
            return {**self.status(), "storage": storage(self.cfg)}
        if path == "/api/snapshots":
            return {"snapshots": snapshots(self.cfg.snapshots_dir)}
        if path.startswith("/api/day/"):
            day = path[len("/api/day/"):]
            if not valid_day(day):
                return None
            eps = day_episodes(self.cfg.events_dir, day, resolve=self.names().name, visitor=self.visitors().name)
            for ep in eps:
                ep.pop("events", None)
            from .events import read_day
            return {"day": day, "episodes": eps, "records": read_day(self.cfg.events_dir, day),
                    "recording": recording_for_day(self.cfg.ring_dir, self.cfg.snapshots_dir, day),
                    "coverage": coverage(self.cfg.events_dir, day, status=self.status())}
        if path == "/api/visitors":
            return {"visitors": self.visitor_table()}
        if path == "/api/devices":
            seen = self.seen()
            rows = device_rows(seen, self.names(), self.cfg.quiet_min_rssi_dbm, leader_router=self.leader_router(),
                               mesh_generation=self.mesh_generation(), key_fresh_s=self.cfg.key_fresh_s,
                               ha=self.ha_availability())
            return {"devices": select_devices(rows, dominant_pan(seen, self.cfg.pan_id, self.cfg.state_dir),
                                              query.get("only", ""),
                                              query.get("sort", "name"), query.get("dir", ""))}
        if path.startswith("/api/device/"):
            names = self.names()
            try:
                addrs, name = names.resolve(unquote(path[len("/api/device/"):]).strip())
            except ValueError as exc:
                return {"error": str(exc)}
            eps = devices_history(self.cfg.events_dir, addrs)
            for ep in eps:
                ep.pop("events", None)
            seen = self.seen()
            table = seen.table
            # addr and last_seen describe the live address (the shape
            # sensors were written against); the per-address rows of a
            # device whose address rotates are beside it.
            primary = live_address(addrs, table)
            live = next((r for r in device_rows(seen, names, self.cfg.quiet_min_rssi_dbm,
                                                leader_router=self.leader_router(),
                                                mesh_generation=self.mesh_generation(),
                                                key_fresh_s=self.cfg.key_fresh_s, ha=self.ha_availability())
                         if r["addr"] == primary), {})
            return {"addr": primary, "addresses": addrs, "name": name if name != addrs[0] else None,
                    "live": {k: live.get(k) for k in ("role", "rloc16", "rloc16_ts", "router_id",
                                                      "leader", "parent", "parent_addr", "border_router",
                                                      "rotated_to", "generation", "generation_ts", "key_sequences",
                                                      "parent_generation", "mesh_generation", "lag",
                                                      "key_lagging", "ha_state", "ha_since", "ha_burst_id")},
                    "last_seen": table.get(primary),
                    "addresses_seen": {a: table.get(a) for a in addrs},
                    "episode_days": DEVICE_HISTORY_DAYS, "episodes": eps}
        if path == "/api/days":
            return {"days": day_index(self.cfg.events_dir)}
        return None

    # --------------------------------------------------------- routing

    def respond(self, path: str, query_string: str = "") -> tuple[int, str, bytes]:
        """(status, content-type, body) for a request path."""
        if len(path) > 1:
            path = path.rstrip("/")   # /devices/ and /day/2026-09-02/ are the same pages
        query = {k: v[-1] for k, v in parse_qs(query_string).items()}
        if path.startswith("/api/"):
            data = self.api(path, query)
            if data is None:
                return 404, "application/json", b'{"error": "not found"}'
            status = 404 if "error" in data else 200
            return status, "application/json", json.dumps(data, indent=1).encode()
        if path in ("/", "/day"):
            return 200, "text/html; charset=utf-8", self.day_page(today(), query.get("min", "")).encode()
        if path.startswith("/day/"):
            day = path[len("/day/"):]
            if not valid_day(day):
                return 404, "text/plain", b"bad day"
            return 200, "text/html; charset=utf-8", self.day_page(day, query.get("min", "")).encode()
        if path == "/devices":
            return 200, "text/html; charset=utf-8", self.devices_page(
                query.get("only", ""), query.get("sort", "name"), query.get("retired", ""),
                query.get("dir", "")).encode()
        if path == "/help":
            return 200, "text/html; charset=utf-8", self.help_page().encode()
        if path == "/status":
            return 200, "text/html; charset=utf-8", self.status_page().encode()
        if path == "/snapshots":
            return 200, "text/html; charset=utf-8", self.snapshots_page().encode()
        if path == "/visitors":
            return 200, "text/html; charset=utf-8", self.visitors_page().encode()
        if path == "/keys":
            return 200, "text/html; charset=utf-8", self.keys_page().encode()
        if path.startswith("/device/"):
            target = unquote(path[len("/device/"):]).strip()
            if not target or len(target) > 100:
                return 404, "text/plain", b"bad device"
            body = self.device_page(target)
            return (404 if "<h1>no such device</h1>" in body else 200), "text/html; charset=utf-8", body.encode()
        return 404, "text/plain", b"not found"


def make_server(cfg, bind: str, port: int) -> ThreadingHTTPServer:
    # review.dominant_pan reaches for Pipeline only when status.json has no
    # dominant_pan to read, which may be hours in. A deploy that rsyncs
    # pipeline.py into place meanwhile would load the new module into this
    # old process; loaded here, the server is one version of the code.
    from .pipeline import Pipeline  # noqa: F401  (warmed, used by review.dominant_pan)
    site = Site(cfg)

    class Handler(BaseHTTPRequestHandler):
        server_version = "threadwatch"
        # A thread and an fd per connection, and nothing reaps them: a peer
        # that vanishes without FIN/RST (a phone that sleeps mid-request, a
        # wifi drop) would otherwise be held for the life of the process,
        # until the accept loop hits the fd limit and the pages go dead
        # while the process still looks healthy. handle_one_request turns
        # the socket timeout into close_connection.
        timeout = 30

        def do_GET(self):
            try:
                url = urlparse(self.path)
                status, ctype, body = site.respond(url.path, url.query)
            except Exception as exc:  # a page bug is a 500, never a dead server
                error = f"{type(exc).__name__}: {exc}"
                if self.path.startswith("/api/"):
                    status, ctype, body = 500, "application/json", json.dumps({"error": error}).encode()
                else:
                    status, ctype, body = 500, "text/plain", f"error: {error}".encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((bind, port), Handler)


def serve(cfg, bind: str = "127.0.0.1", port: int = 8080) -> None:
    httpd = make_server(cfg, bind, port)
    state = cfg.state_dir
    print(f"[threadwatch] web: http://{bind}:{httpd.server_port}/ (state {state})"
          + ("" if state.is_dir() else ": does not exist yet, so the pages are empty until "
                                       "threadwatch record has started"), flush=True)
    # In the container this process is PID 1, which the kernel does not
    # deliver a default-action signal to: without a handler, stop is ignored.
    # shutdown() must not run on the thread inside serve_forever, or it
    # blocks waiting for a loop that cannot proceed.
    signal.signal(signal.SIGTERM,
                  lambda *_: threading.Thread(target=httpd.shutdown, daemon=True).start())
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
