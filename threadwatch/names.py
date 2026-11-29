"""Device naming and last-seen tracking.

Maps 802.15.4 extended addresses to human names using a devices.json
inventory, and keeps a per-address last-seen table so quiet/vanished
devices can be reported without any controller (Home Assistant, HomeKit)
integration.

Inventory format (config/devices.json) — a JSON list; each entry may use
either a single `extendedAddress` or a list `extendedAddresses` (devices
such as Apple TVs rotate their extended address, so keep every address
ever observed):

    [
      {"name": "Office Air Quality", "extendedAddress": "66417FE110ED6950"},
      {"name": "Library Apple TV",
       "extendedAddresses": ["B62C32BF669272DB", "E6C279E8F0C70298"],
       "model": "Apple TV 4K", "note": "rotates its address"}
    ]

The inventory is identity plus the person's own judgement of a device: a
name, the addresses it has used, optionally a `model` and a free-text
`note`, and the two tolerances nothing on the air can tell the recorder,
`hold_s` (silent, or unavailable in Home Assistant, this long before a
warning) and `mute` (the device's own trouble a notice, never paged:
device_quiet, ha_unavailable, poll_starvation, rssi_degradation,
reboots_climbing).
What a device is doing on the mesh (router or child, leader, parent)
changes without anyone editing a file, so the recorder learns it from
traffic and never reads it from here. Other fields are ignored, so a
file produced by another tool loads as long as it has names and
addresses.

Apple hubs (Apple TV, HomePod) change their Thread extended address on
every reboot, so their entries would go stale within weeks. The recorder
finds every border router on the LAN over mDNS (threadwatch/mdns.py),
where the hostname is stable and the current extended address is
advertised, and keeps hostname -> address in the state file
border-routers.json. An entry is tied to a hostname either explicitly,
with `"borderRouter": "appletv-library.local"` (`threadwatch import`
writes it), or implicitly, the first time a discovered address matches
one the entry lists; from then on a new address for that hostname is
named from the entry without anyone editing this file. The addresses
the entry lists still name the device on their own, so nothing depends
on mDNS being reachable.

Two helpers keep the file from being hand-written: `threadwatch devices
--suggest` prints a ready-to-paste entry per unknown address, prefilled
with any SRP hostname the credentialed pipeline harvested for it, and
`threadwatch name <addr> <name>` appends one (or adds a rotated address
to a device already listed under that name). `threadwatch hold <name>
2h` and `threadwatch mute <name>` set the tolerances.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Iterator

_EXT_ADDR = re.compile(r"^[0-9a-f]{16}$")


def _norm(addr: str) -> str:
    return addr.replace(":", "").strip().lower()


def entry_addresses(entry: dict) -> list[str]:
    """Every address an inventory entry lists, as written: the
    `extendedAddresses` list and then a single `extendedAddress`.

    A field of the wrong type yields nothing rather than raising: the file
    is hand-edited, and `"extendedAddresses": 123` used to raise TypeError
    out of here - which stopped the recorder from starting, failed every
    page that names a device, and took doctor down with them, where a
    stray entry or a mistyped address is only skipped and reported.
    address_field_error says what is wrong with one, for the callers that
    tell the operator."""
    listed = entry.get("extendedAddresses")
    addrs = [str(a) for a in listed] if isinstance(listed, (list, tuple)) else []
    one = entry.get("extendedAddress")
    if one and isinstance(one, (str, int, float)) and not isinstance(one, bool):
        addrs.append(str(one))
    return addrs


def hold_value_error(hold) -> str | None:
    """What is wrong with a `hold_s` value, or None for a usable one: a
    number of seconds, more than 0. A bool is a number to Python and a
    mistake to a person, so it is refused with the rest."""
    if hold is None:
        return None
    if isinstance(hold, bool) or not isinstance(hold, (int, float)) or hold != hold or hold in (
            float("inf"), float("-inf")) or hold <= 0:
        return f"hold_s must be a number of seconds, more than 0, not {hold!r}"
    return None


def tolerance_field_error(entry: dict) -> str | None:
    """What is wrong with an entry's `hold_s` or `mute`, or None when
    both can be read. A bad one is ignored by the recorder and named by
    doctor, like a mistyped address; the entry's name and addresses
    stand."""
    bad = hold_value_error(entry.get("hold_s"))
    if bad:
        return bad
    mute = entry.get("mute")
    if mute is not None and not isinstance(mute, bool):
        return f"mute must be true or false, not {mute!r}"
    return None


# The seconds unit is required after an h or m part: a trailing bare
# number read `1h30` as 1 h 0 min 30 s. A bare number alone is seconds.
_DURATION = re.compile(r"^\s*(?:(\d+)\s*h)?\s*(?:(\d+)\s*m)?\s*(?:(\d+)\s*s)?\s*$", re.I)


def parse_duration(text: str) -> float:
    """'2h', '30m', '1h30m', '7200' or '90s' -> seconds. A bare number is
    seconds only when it is the whole text."""
    if re.fullmatch(r"\s*\d+\s*", text or ""):
        return float(int(text))
    m = _DURATION.match(text or "")
    if not m or not any(m.groups()):
        raise ValueError(f"{text!r} is not a duration (try 2h, 30m, 1h30m or 7200)")
    h, mi, s = (int(g) if g else 0 for g in m.groups())
    return float(h * 3600 + mi * 60 + s)


def fmt_hold(seconds: float | None) -> str:
    if seconds is None:
        return "default"
    seconds = int(seconds)
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def address_field_error(entry: dict) -> str | None:
    """What is wrong with the shape of this entry's address fields, or
    None when they can be read. Not whether the addresses themselves are
    valid: that is _EXT_ADDR, per address, and reported per address."""
    listed = entry.get("extendedAddresses")
    if listed is not None and not isinstance(listed, (list, tuple)):
        return f"extendedAddresses is {type(listed).__name__}, not a list"
    one = entry.get("extendedAddress")
    if one and (isinstance(one, bool) or not isinstance(one, (str, int, float))):
        return f"extendedAddress is {type(one).__name__}, not one address"
    return None


def _entry_named(entries: list[dict], name: str) -> dict | None:
    want = name.strip().lower()
    return next((e for e in entries if (e.get("name") or "").strip().lower() == want), None)


def _entry_for_border_router(entries: list[dict], hostname: str) -> dict | None:
    want = hostname.rstrip(".").lower()
    return next((e for e in entries if str(e.get("borderRouter") or "").rstrip(".").lower() == want), None)


def _entry_listing(entries: list[dict], addrs) -> dict | None:
    """The first entry that lists any of ``addrs``."""
    want = {_norm(str(a)) for a in addrs}
    return next((e for e in entries if want & {_norm(str(x)) for x in entry_addresses(e)}), None)


class AmbiguousName(ValueError):
    """A name fragment that matches several inventory names; `candidates`
    holds them, sorted, for whoever asks the user to pick."""

    def __init__(self, target: str, candidates: list[str]):
        self.target, self.candidates = target, sorted(candidates)
        super().__init__(f"ambiguous name {target!r}: {self.candidates}")


class DeviceNames:
    def __init__(self, inventory_path: Path | None, learned_path: Path | None = None,
                 rotations_path: Path | None = None):
        """``learned_path``: the recorder's border-routers.json, whose
        hostname -> address bindings name a rebooted Apple hub's new
        address after the inventory (which lists only old ones).
        ``rotations_path``: its device-rotations.json, the same for any
        device the recorder saw take a new address (rotate)."""
        self.inventory_path = inventory_path
        self.learned_path = learned_path
        self.rotations_path = rotations_path
        self.persist_rotations = True          # a replay reads the file and never writes it back
        self.by_addr: dict[str, dict] = {}
        self.entries: list[dict] = []
        self.rotations: dict[str, dict] = {}         # addr -> {previous, name, evidence, ts}
        self.border_routers: dict[str, dict] = {}    # addr -> {hostname, instance, vendor, model, name, retired}
        # Addresses an mDNS advertisement put under an entry, rather than the
        # inventory. They carry the entry's name, because that is what the
        # browse is for, but they are not members of it: nobody has confirmed
        # that this address is that device, and entry_addresses_of decides
        # whose silence one address's traffic answers for.
        self.learned: set[str] = set()
        self._load()

    def reload(self) -> bool:
        """Read the three files again, as at construction: the recorder,
        when devices.json changed under it. The same object, so whoever
        holds it (the HA tracker) sees the new inventory. False, and
        nothing changed, when the file now reads as no entries while the
        loaded inventory has some (_load)."""
        return self._load()

    def _load(self) -> bool:
        """Build every table from the files into fresh dicts, then assign
        them. Never the loaded ones changed in place: the HA worker thread
        holds a shallow copy of ``entries`` while the capture thread
        reloads. An inventory that reads as empty is not traded for a
        loaded one that is not: a save caught mid-write, or an edit that
        broke the JSON, would otherwise make every device unknown."""
        inventory_path = self.inventory_path
        by_addr: dict[str, dict] = {}
        entries: list[dict] = []
        rotations = load_rotations(self.rotations_path)
        border_routers: dict[str, dict] = {}
        learned: set[str] = set()
        if inventory_path and inventory_path.exists():
            # The file is hand-edited (README): a trailing comma or a
            # truncated save is the likeliest damage, and it must not stop
            # the recorder or 500 every review page any more than a stray
            # entry does. Said loudly, since every device is unknown until
            # it is fixed; threadwatch doctor reports it as a failure.
            try:
                raw = json.loads(inventory_path.read_text())
            except ValueError as exc:
                print(f"[threadwatch] {inventory_path.name} is not valid JSON ({exc}): ignoring the file, "
                      "so every device is unknown until it is fixed (threadwatch doctor checks it)",
                      file=sys.stderr, flush=True)
                raw = []
            if not isinstance(raw, list):
                print(f"[threadwatch] {inventory_path.name}: expected a list of devices, got "
                      f"{type(raw).__name__}; ignoring the file", file=sys.stderr, flush=True)
                raw = []
            # A hand-edit can leave a bare string or a stray null behind. One bad
            # entry must not stop the recorder or 500 every review page.
            entries = [e for e in raw if isinstance(e, dict)]
            for entry in entries:
                bad = tolerance_field_error(entry)
                if bad:
                    # The tolerance is ignored, the entry is kept: a typo
                    # in a hold must not make the device unknown.
                    print(f"[threadwatch] {inventory_path.name}: {bad} in the entry for "
                          f"{entry.get('name')!r}: the default hold applies and it is not muted "
                          "until it is fixed (threadwatch doctor checks it)", file=sys.stderr, flush=True)
                shape = address_field_error(entry)
                if shape:
                    # The addresses of this one entry are lost; the file is
                    # not. Said as loudly as a mistyped address is.
                    print(f"[threadwatch] {inventory_path.name}: {shape} in the entry for "
                          f"{entry.get('name')!r}: its addresses are ignored, so its device stays "
                          "unknown until it is fixed (threadwatch doctor checks it)",
                          file=sys.stderr, flush=True)
                for a in entry_addresses(entry):
                    n = _norm(str(a))
                    # Every inventory address is fed to the decryptor's nonce
                    # search as raw hex; a stray 0x prefix or dash would
                    # raise there, in the capture loop, on every frame.
                    if not _EXT_ADDR.match(n):
                        print(f"[threadwatch] {inventory_path.name}: ignoring address {a!r} of "
                              f"{entry.get('name')!r}: not 16 hex digits", file=sys.stderr, flush=True)
                        continue
                    owner = by_addr.get(n)
                    if owner is not None and owner is not entry:
                        # One address, one entry (README): a second claim
                        # used to win silently, its name, hold and mute
                        # over the first's, by nothing but file order.
                        print(f"[threadwatch] {inventory_path.name}: address {n} is in the entries for "
                              f"{owner.get('name')!r} and {entry.get('name')!r}: the first is used "
                              "until it is fixed (threadwatch doctor checks it)", file=sys.stderr, flush=True)
                        continue
                    by_addr[n] = entry
        if not entries and self.entries:
            return False
        for host, rec in load_border_routers(self.learned_path).items():
            addr = _norm(str(rec.get("addr") or ""))
            if not _EXT_ADDR.match(addr):
                continue
            # The current address, then every address the hub retired
            # (the recorder writes each rotation to `previous`): a retired
            # address keeps the name, so the device page and `device` still
            # tell the device's story across its reboots, in every process
            # and not only the one that saw the rotation happen.
            retired = [_norm(str(p.get("addr") or "")) for p in (rec.get("previous") or []) if isinstance(p, dict)]
            # The entry, as the browse finds it: by hostname, by an address
            # the entry lists (the one the hub had when it was listed, now
            # retired, survives the entry being renamed), then by the name
            # the record carries.
            entry = (_entry_for_border_router(entries, host)
                     or _entry_listing(entries, [addr] + retired)
                     or (_entry_named(entries, rec["name"]) if rec.get("name") else None))
            for a, is_current in [(addr, True)] + [(a, False) for a in reversed(retired)]:
                if not _EXT_ADDR.match(a) or a in border_routers:
                    continue
                border_routers[a] = {"hostname": host, "instance": rec.get("instance"),
                                     "vendor": rec.get("vendor"), "model": rec.get("model"),
                                     "name": rec.get("name"), "retired": not is_current}
                if entry is not None and a not in by_addr:
                    by_addr[a] = entry          # the same binding learn() makes, restored
                    learned.add(a)
        # Rotations the recorder saw, oldest first, so A -> B -> C names C
        # through B. The same binding rotate() made, restored; an address
        # the inventory has since been given keeps the inventory's word.
        # A previous address the inventory no longer lists (taken out
        # before the new one was confirmed) falls back to the name the
        # record wrote down: the name, as ever, not membership.
        for a, rec in sorted(rotations.items(), key=lambda kv: kv[1].get("ts") or 0):
            entry = by_addr.get(_norm(str(rec.get("previous") or "")))
            if entry is None and rec.get("name"):
                entry = _entry_named(entries, str(rec["name"]))
            if entry is not None and a not in by_addr:
                by_addr[a] = entry
                learned.add(a)
        # Bindings this process holds that the files no longer anchor: a
        # browse record carries the entry's name and a rotation its
        # previous address, so renaming the entry, or taking the old
        # address out of it before the new one was confirmed, left the
        # device's live address unnamed on every load. Carried to the new
        # entry of the same device, by a listed address it shares with the
        # old one, else by the old one's name; an address the inventory
        # has since been given keeps the inventory's word, as above.
        for a in self.learned:
            old = self.by_addr.get(a)
            if a in by_addr or old is None:
                continue
            entry = _entry_listing(entries, entry_addresses(old))
            if entry is None and old.get("name"):
                entry = _entry_named(entries, str(old["name"]))
            if entry is not None:
                by_addr[a] = entry
                learned.add(a)
        self.by_addr, self.entries, self.rotations = by_addr, entries, rotations
        self.border_routers, self.learned = border_routers, learned
        return True

    def rotate(self, addr: str, previous: str, evidence: str, ts: float) -> tuple[str | None, bool]:
        """The device at ``previous`` now answers to ``addr``: name the new
        address from the old one's entry (learn: the name, not membership;
        `threadwatch name` confirms it) and remember the rotation in
        device-rotations.json, so every later process names it too.
        Returns the name, and whether this rotation is news (False when
        the file already records it, so it is said once)."""
        a, p = _norm(addr), _norm(previous)
        entry = self.by_addr.get(p)
        if entry is not None and a not in self.by_addr:
            self.learn(a, entry)
        name = self.name(a) or self.name(p)
        rec = self.rotations.get(a)
        if rec is not None and rec.get("previous") == p:
            return name, False
        self.rotations[a] = {"previous": p, "name": name, "evidence": evidence, "ts": ts}
        if len(self.rotations) > ROTATIONS_MAX:
            oldest = sorted(self.rotations, key=lambda k: self.rotations[k].get("ts") or 0)
            for k in oldest[:len(self.rotations) - ROTATIONS_MAX]:
                del self.rotations[k]
        self._save_rotations()
        return name, True

    def _save_rotations(self) -> None:
        if self.rotations_path is None or not self.persist_rotations:
            return
        try:
            self.rotations_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.rotations_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.rotations, indent=1))
            tmp.replace(self.rotations_path)
        except OSError as exc:
            print(f"[threadwatch] {self.rotations_path.name} not written ({exc}): the rotation is named "
                  "in this process only", file=sys.stderr, flush=True)

    def entry_named(self, name: str) -> dict | None:
        return _entry_named(self.entries, name)

    def entry_for_border_router(self, hostname: str) -> dict | None:
        """The entry that names this border router explicitly."""
        return _entry_for_border_router(self.entries, hostname)

    def learn(self, addr: str, entry: dict) -> None:
        """Name an address from an inventory entry (a border router's new
        address after a reboot).

        The name only, when the entry does not list the address: see
        self.learned. An mDNS advertisement is anyone on the LAN, so the
        address is called what the hostname says without being taken for a
        member of the entry, which is what would let its traffic answer for
        the device's own silence.

        An address the entry does list is a different matter: the operator
        wrote it there, by hand or with `threadwatch name`, and that is the
        confirmation the unverified rotations ask for. The browse renaming
        it must not quietly undo that -- it is the same binding, arrived at
        with more behind it -- so it is dropped from self.learned instead.
        """
        a = _norm(addr)
        self.by_addr[a] = entry
        if a in {_norm(str(x)) for x in entry_addresses(entry)}:
            self.learned.discard(a)
        else:
            self.learned.add(a)

    def name(self, addr: str) -> str | None:
        entry = self.by_addr.get(_norm(addr))
        return (str(entry["name"]) if entry and entry.get("name") else None)

    def hold_s(self, addr: str) -> float | None:
        """The entry's own hold before a warning (device_quiet, and
        ha_unavailable), in seconds; None for the configured default. Any
        address of the entry, an mDNS-learned one included: the tolerance
        is the device's, whichever address it is using."""
        entry = self.by_addr.get(_norm(addr))
        hold = entry.get("hold_s") if entry else None
        return None if hold is None or hold_value_error(hold) else float(hold)

    def muted(self, addr: str) -> bool:
        """Whether the entry says the device's own trouble is a notice."""
        entry = self.by_addr.get(_norm(addr))
        return bool(entry) and entry.get("mute") is True

    def addresses_of(self, addr: str) -> list[str]:
        """Every inventory address that belongs to the same device as
        ``addr``: the entry's own list, plus any other entry under the same
        name (a rotating device is sometimes listed once per address). The
        address itself comes first; an address not in the inventory is a
        device of one."""
        addr = _norm(addr)
        name = self.name(addr)
        out = [addr]
        if name:
            for a, entry in self.by_addr.items():
                if (entry.get("name") or "").lower() == name.lower() and a not in out:
                    out.append(a)
        return out

    def entry_addresses_of(self, addr: str) -> list[str]:
        """The addresses listed in the one inventory entry ``addr`` belongs
        to, ``addr`` first; an address in no entry is a device of one.

        Narrower than addresses_of on purpose: that one also gathers other
        entries under the same name, and inferring one device from a shared
        name would let an unrelated device's traffic answer for this one.
        An address the inventory does not list and only mDNS put under the
        entry is a device of one here for the same reason: the callers use
        this to decide whose silence a frame ends, and an advertisement
        nobody can check must not end anybody's.
        """
        a = _norm(addr)
        entry = self.by_addr.get(a)
        if entry is None or a in self.learned:
            return [a]
        out = [a]
        for other in entry_addresses(entry):
            other = _norm(other)
            if other and other != a and other not in out:
                out.append(other)
        return out

    def resolve(self, target: str) -> tuple[list[str], str]:
        """A 16-hex address, or a case-insensitive substring of one
        inventory name, to (every address of that device, display name).
        Raises AmbiguousName (a ValueError carrying the candidates) when the
        text matches several names, and ValueError when it matches nothing."""
        t = _norm(target)
        if _EXT_ADDR.match(t):
            return self.addresses_of(t), self.name(t) or t
        matches: dict[str, list[str]] = {}
        for a, entry in self.by_addr.items():
            name = str(entry.get("name") or "")
            if name and target.strip().lower() in name.lower():
                matches.setdefault(name, []).append(a)
        exact = [n for n in matches if n.lower() == target.strip().lower()]
        if exact:
            matches = {exact[0]: matches[exact[0]]}
        if len(matches) == 1:
            name, addrs = next(iter(matches.items()))
            return addrs, name
        if matches:
            raise AmbiguousName(target, list(matches))
        raise ValueError(f"{target!r} is neither a 16-hex-char address nor a known device name")


_warned_unreadable: set = set()     # state files already complained about, once per process


def _warn_once(path, message: str) -> None:
    if path in _warned_unreadable:
        return
    _warned_unreadable.add(path)
    print(f"[threadwatch] {message}", file=sys.stderr, flush=True)


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def last_seen_row_problem(row: dict) -> str | None:
    """Why a last-seen row cannot be used, or None. The recorder writes
    every row with numeric first_seen, last_seen and frames and an object
    of frame types, and reads them without looking: a row missing one, or
    holding the wrong type (a hand repair that closed a row too early),
    stopped every start at the quiet check or the first frame from that
    device. doctor reports the same rows."""
    for key in ("first_seen", "last_seen"):
        if not _is_number(row.get(key)):
            return f"{key} is {row.get(key)!r}, not a number"
    if not isinstance(row.get("frames"), int) or isinstance(row.get("frames"), bool):
        return f"frames is {row.get('frames')!r}, not a whole number"
    if not isinstance(row.get("types"), dict):
        return f"types is {row.get('types')!r}, not an object"
    return None


class LastSeen:
    """Tracks when each source address (extended, 16-hex-char) last transmitted."""

    def __init__(self, state_path: Path | None):
        """``state_path`` None: an in-memory table that is never saved
        (replay must not touch the live recorder's state).

        A file that does not parse is a week of first_seen, frames and
        announced silences, and the only record of which devices died
        while the recorder was down. Starting from an empty table is the
        only way to keep recording, but it must not look like a first
        run: the recorder says so, and the first save moves the broken
        file aside as <name>.corrupt instead of writing over it."""
        self.state_path = state_path
        self.table: dict[str, dict] = {}
        self.unreadable: Exception | None = None
        if state_path is not None and state_path.exists():
            try:
                table = json.loads(state_path.read_text())
                if not isinstance(table, dict):
                    raise ValueError(f"expected an object, got {type(table).__name__}")
                # A row that is not an object has no .get, and every row is
                # read that way at start-up: one would have stopped the
                # recorder from starting. Such rows are dropped and said.
                rows = {a: r for a, r in table.items() if isinstance(r, dict)}
                if len(rows) < len(table):
                    print(f"[threadwatch] {state_path.name}: dropping {len(table) - len(rows)} row(s) that are "
                          "not objects", file=sys.stderr, flush=True)
                # Every key is fed to the decryptor's nonce search as raw
                # hex, as the inventory's addresses are (DeviceNames checks
                # those for the same reason): a 0x prefix, a dash or a
                # colon form from a hand-edit or a file merged from another
                # host raised there, in the capture loop, on the next
                # short-source frame, every run. Colons and case are
                # forgiven; anything else is dropped and named.
                self.table = {}
                for a, r in rows.items():
                    n = _norm(str(a))
                    if not _EXT_ADDR.match(n):
                        print(f"[threadwatch] {state_path.name}: dropping row {a!r}: not 16 hex digits",
                              file=sys.stderr, flush=True)
                    elif (problem := last_seen_row_problem(r)) is not None:
                        print(f"[threadwatch] {state_path.name}: dropping row {a!r}: {problem}",
                              file=sys.stderr, flush=True)
                    elif n not in self.table:
                        instances = r.get("matter_instances")
                        if instances is not None and not (isinstance(instances, list)
                                                          and all(isinstance(i, str) for i in instances)):
                            r.pop("matter_instances")   # only an identity hint: the row itself is good
                        self.table[n] = r
            except (ValueError, OSError) as exc:
                self.unreadable = exc
                if state_path not in _warned_unreadable:
                    _warned_unreadable.add(state_path)
                    print(f"[threadwatch] {state_path.name} is unreadable ({exc}): starting from an empty "
                          f"table, so nothing is known about the devices until they are heard again; the "
                          f"recorder keeps the file as {state_path.name}.corrupt when it next saves",
                          file=sys.stderr, flush=True)
        self._dirty = False
        self._last_save = 0.0

    def touch(self, addr: str | None, ts: float, ftype: int | None,
              pan: int | None = None, rssi: float | None = None, heard: dict | None = None) -> None:
        """One sighting. ``heard`` is the merged frame's copies by radio
        label (Frame.heard); with named radios the row keeps, per radio,
        how many frames it heard (heard_by), when it last did
        (last_seen_by) and its own RSSI average (rssi_by_radio), beside
        the best-ear figures every other reader judges by. An unnamed
        single dongle adds none of it: its rows stay as they were."""
        if not addr or len(addr) != 16:  # extended addresses only
            return
        row = self.table.setdefault(addr, {"first_seen": ts, "frames": 0, "types": {}})
        row["last_seen"] = ts
        row["frames"] += 1
        if ftype is not None:
            key = str(ftype)
            row["types"][key] = row["types"].get(key, 0) + 1
        if pan is not None:
            row["pan"] = pan   # last source PAN; lets quiet checks skip foreign meshes
        if rssi is not None:
            # Slow EWMA of received signal strength at the sniffer. Devices
            # near the receiver's floor (-85 dBm and below) drop out for tens
            # of minutes at a time; that is reception, not device silence.
            prev = row.get("rssi")
            row["rssi"] = round(rssi if prev is None else 0.95 * prev + 0.05 * rssi, 1)
        if heard and any(label is not None for label in heard):
            by, last, levels = (row.setdefault(k, {}) for k in ("heard_by", "last_seen_by", "rssi_by_radio"))
            for label, copy in heard.items():
                key = label if label is not None else "radio"
                by[key] = by.get(key, 0) + 1
                last[key] = ts
                if copy.rssi is not None:
                    prev = levels.get(key)
                    levels[key] = round(copy.rssi if prev is None else 0.95 * prev + 0.05 * copy.rssi, 1)
        self._dirty = True

    def maybe_save(self, interval: float = 30.0) -> None:
        now = time.time()
        if self._dirty and now - self._last_save >= interval:
            self.save()

    def save(self) -> None:
        if self.state_path is None:
            self._dirty = False
            return
        if self.unreadable is not None:
            self._keep_aside()
        # Copied before it is serialised: the watchdog's stall path saves
        # from its own thread while the capture thread may still be adding
        # rows, and json.dumps over the live table raises "dictionary
        # changed size during iteration". Retried as Detector.snapshot is,
        # rather than losing the save the stall path exists to make.
        for attempt in range(3):
            try:
                blob = json.dumps(dict(self.table))
                break
            except RuntimeError:
                if attempt == 2:
                    raise
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(blob)
        tmp.replace(self.state_path)
        self._dirty = False
        self._last_save = time.time()

    def _keep_aside(self) -> None:
        """Move the file that would not parse out of the way of the first
        save, never over an earlier one kept the same way."""
        self.unreadable = None
        if not self.state_path.exists():
            return
        kept = self.state_path.with_name(self.state_path.name + ".corrupt")
        if kept.exists():
            kept = kept.with_name(f"{kept.name}-{int(time.time())}")
        try:
            self.state_path.replace(kept)
        except OSError as exc:
            print(f"[threadwatch] could not keep {self.state_path.name} aside as {kept.name}: {exc}",
                  file=sys.stderr, flush=True)
            return
        print(f"[threadwatch] unreadable {self.state_path.name} kept as {kept.name}", file=sys.stderr, flush=True)

    def report(self, names: DeviceNames, quiet_after_s: float | None = None,
               now: float | None = None, min_rssi_dbm: float = -82.0,
               dominant: int | None = None, visitors: "VisitorNames | None" = None) -> dict:
        """Quiet, active and unknown devices. "Quiet" is one thing
        everywhere: what the recorder announced (the row's persisted
        quiet_reported flag, set after [quiet] silence_s of silence it
        was up to hear), which is also what the review pages show.
        ``quiet_after_s`` instead lists every device silent that long on
        the wall clock, for a table no recorder is judging. Either way
        a retired address (an Apple hub's before its reboot) and a device
        on another PAN (``dominant``) are never quiet, as in the
        pipeline; they still count as unknown if unnamed."""
        now = now or time.time()
        quiet, active, unknown = [], [], []
        for addr, row in sorted(self.table.items(), key=lambda kv: kv[1]["last_seen"]):
            silent_for = now - row["last_seen"]
            name = names.name(addr)
            rssi = row.get("rssi")
            item = {
                "addr": addr,
                "name": name,
                "visitor": visitors.name(addr) if visitors else None,   # a labelled phone, here right now
                "frames": row["frames"],
                "first_seen": row.get("first_seen"),
                "last_seen": row["last_seen"],
                "silent_for_s": round(silent_for, 1),
                "rssi_dbm": rssi,
                "reception": reception(rssi, min_rssi_dbm),
            }
            if name is None and item["visitor"] is None:
                unknown.append(item)
            judged = not row.get("rotated_to") and (
                dominant is None or row.get("pan") is None or row.get("pan") == dominant)
            if quiet_after_s is None:
                is_quiet = judged and bool(row.get("quiet_reported"))
            else:
                is_quiet = judged and silent_for > quiet_after_s
            if is_quiet:
                quiet.append(item)
            elif judged:
                active.append(item)
        return {"quiet": quiet, "active_count": len(active), "unknown": unknown}


def load_border_routers(path: Path | None) -> dict[str, dict]:
    """border-routers.json: {hostname: {addr, name, instance, vendor, model,
    since, seen, previous: [{addr, until}]}}, written by the recorder."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}                       # not browsed yet
    except (OSError, ValueError) as exc:
        _warn_once(path, f"{path.name} is unreadable ({exc}): a border router that has rotated its address "
                         "keeps its old one until the next mDNS browse, and the addresses it has retired "
                         "lose their name")
        return {}
    if not isinstance(data, dict):
        _warn_once(path, f"{path.name} is not an object: the border routers are re-learned at the next "
                         "mDNS browse, and the addresses they have retired lose their name")
        return {}
    # A row that is not an object (a hand-edit, a half-restored backup)
    # has no .get, and every reader of a row asks it: the recorder could
    # not start on one. Rows are dropped, never the file.
    return {host: rec for host, rec in data.items() if isinstance(rec, dict)}


ROTATIONS_MAX = 256


def load_rotations(path: Path | None) -> dict[str, dict]:
    """device-rotations.json: {addr: {previous, name, evidence, ts}}, one
    per address the recorder saw a device move to, written by rotate()."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        _warn_once(path, f"{path.name} is unreadable ({exc}): a device that took a new address keeps "
                         "its old name only until the next registration says so again")
        return {}
    if not isinstance(data, dict):
        return {}
    return {_norm(str(a)): rec for a, rec in data.items()
            if isinstance(rec, dict) and _EXT_ADDR.match(_norm(str(a)))
            and _EXT_ADDR.match(_norm(str(rec.get("previous") or "")))}


def load_names(cfg) -> DeviceNames:
    """The inventory plus what the recorder has learned about border
    routers and rotated devices: the one way every command and page
    should build names."""
    return DeviceNames(cfg.devices_path, cfg.state_dir / "border-routers.json",
                       cfg.state_dir / "device-rotations.json")


class VisitorNames:
    """config/visitors.json: labels for addresses that visit the mesh (the
    household's phones), in the inventory's shape (name, extendedAddress
    or extendedAddresses) but deliberately not in the inventory. An
    inventory entry makes an address a device whose silence pages; a
    visitor's silence is a visit ending. The label changes what the pages
    and the visit records call the address, and makes every stay of it as
    a child a visit, however long (an unlabelled one must leave within
    5 min). Missing file: no
    labels. A damaged file is said once and ignored, as devices.json is."""

    def __init__(self, path: Path | None):
        self.path = path
        self.by_addr: dict[str, dict] = {}
        self.entries: list[dict] = []
        self._load()

    def reload(self) -> bool:
        """Read the file again (DeviceNames.reload): False, and nothing
        changed, when it now reads as no entries while the loaded labels
        have some."""
        return self._load()

    def _load(self) -> bool:
        """Fresh dicts, then assigned, as DeviceNames._load, and an empty
        read is not traded for loaded labels in the same way."""
        entries = self._read()
        by_addr: dict[str, dict] = {}
        for entry in entries:
            if address_field_error(entry):
                print(f"[threadwatch] {self.path.name}: {address_field_error(entry)} in the entry for "
                      f"{entry.get('name')!r}: ignored", file=sys.stderr, flush=True)
            for a in entry_addresses(entry):
                n = _norm(str(a))
                if _EXT_ADDR.match(n):
                    by_addr[n] = entry
        if not entries and self.entries:
            return False
        self.by_addr, self.entries = by_addr, entries
        return True

    def _read(self) -> list[dict]:
        path = self.path
        if not path or not path.exists():
            return []
        try:
            raw = json.loads(path.read_text())
        except ValueError as exc:
            print(f"[threadwatch] {path.name} is not valid JSON ({exc}): ignoring the file, so visitors "
                  "show by address until it is fixed", file=sys.stderr, flush=True)
            return []
        except OSError as exc:
            print(f"[threadwatch] {path.name} is unreadable ({exc}): visitors show by address",
                  file=sys.stderr, flush=True)
            return []
        if not isinstance(raw, list):
            print(f"[threadwatch] {path.name}: expected a list of visitors, got {type(raw).__name__}; "
                  "ignoring the file", file=sys.stderr, flush=True)
            return []
        return [e for e in raw if isinstance(e, dict)]

    def name(self, addr: str | None) -> str | None:
        entry = self.by_addr.get(_norm(addr)) if addr else None
        return str(entry["name"]) if entry and entry.get("name") else None


def load_visitor_names(cfg) -> VisitorNames:
    return VisitorNames(getattr(cfg, "visitors_path", None))


def rloc16_role(rloc16: str | None) -> dict | None:
    """What a Thread short address says about its holder. The top six bits
    are a router id; a zero low ten bits is the router itself, anything
    else is one of its children. 0xF000 is router 60; 0xC004 is child 4
    of router 48."""
    if not rloc16:
        return None
    try:
        v = int(rloc16, 16)
    except ValueError:
        return None
    rid, cid = v >> 10, v & 0x3FF
    return {"rloc16": rloc16, "router_id": rid, "child_id": cid or None,
            "role": "router" if cid == 0 else "child"}


def router_holders(table: dict[str, dict]) -> dict[int, str]:
    """Which extended address holds each router id, from the RLOC16 each
    row was last seen using, the newest confirmation winning. A child's
    parent is the holder of the router id in its own RLOC16 (parent_address);
    the review pages and the recorder's key-generation detector both ask."""
    holders: dict[int, str] = {}
    for addr, row in sorted(table.items(), key=lambda kv: kv[1].get("rloc16_ts") or 0):
        r = rloc16_role(row.get("rloc16"))
        if r and r["role"] == "router":
            holders[r["router_id"]] = addr
    return holders


def parent_address(row: dict, holders: dict[int, str]) -> str | None:
    """The extended address of a child's parent, or None for a router, an
    address whose role is unknown, or a router id nobody is known to hold."""
    live = rloc16_role(row.get("rloc16"))
    if not live or live["role"] != "child":
        return None
    return holders.get(live["router_id"])


def newest_generation(row: dict) -> tuple[int | None, float | None]:
    """The newest key generation a device's authenticated frames were
    accepted under, MAC or MLE, and when: (None, None) for a row from
    before generations were recorded. The recorder judges only readings
    within [keys] fresh_s; the pages show whatever is on record."""
    best: tuple[int | None, float | None] = (None, None)
    for key in ("counter", "mle_counter"):
        seq, ts = row.get(key + "_seq"), row.get(key + "_ts")
        if isinstance(seq, bool) or not isinstance(seq, int):
            continue
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            continue
        if best[0] is None or seq > best[0] or (seq == best[0] and ts > best[1]):
            best = (seq, float(ts))
    return best


def routers_on_mesh(table: dict[str, dict], mesh: int | None, now: float, fresh_s: float,
                    dominant: int | None = None) -> int:
    """How many routers of our PAN were heard within ``fresh_s`` under
    ``mesh``, the newest key generation heard. A router is judged against
    the mesh only once two are: one device alone on a newer key (a child
    advancing locally, or a router's straggler frame) would otherwise put
    every router behind."""
    n = 0
    for row in table.values():
        if row.get("rotated_to"):
            continue
        pan = row.get("pan")
        if dominant is not None and pan is not None and pan != dominant:
            continue
        seq, ts = newest_generation(row)
        if (mesh is not None and seq == mesh and now - ts <= fresh_s
                and (rloc16_role(row.get("rloc16")) or {}).get("role") == "router"):
            n += 1
    return n


def key_standing(entries: list[dict]) -> dict:
    """Where the devices stand on the network key, for the status page and
    the daily summary alike. Each entry carries ``generation`` (None when
    no fresh reading says), ``role``, ``lag`` against its reference (a
    child's parent, a router's mesh) and optionally ``key_lagging`` (a
    key_lag episode open). ``counts``: devices per generation. ``cut_off``:
    two or more behind, or with an episode open; its frames are dropped.
    ``one_behind``: a child one behind its parent; it works, but the next
    key change cuts it off unless it catches up first. ``unjudged``: how
    many had no fresh reading."""
    counts: dict[int, int] = {}
    cut_off, one_behind, unjudged = [], [], 0
    for e in entries:
        if e.get("generation") is None:
            unjudged += 1
            continue
        counts[e["generation"]] = counts.get(e["generation"], 0) + 1
        lag = e.get("lag")
        if e.get("key_lagging") or (lag is not None and lag >= 2):
            cut_off.append(e)
        elif e.get("role") == "child" and lag == 1:
            one_behind.append(e)
    return {"counts": counts, "cut_off": cut_off, "one_behind": one_behind, "unjudged": unjudged}


def reception(rssi: float | None, min_rssi_dbm: float) -> str:
    """How much a silence from this address means, given how well we hear it."""
    if rssi is None:
        return "unknown"
    return "good" if rssi >= min_rssi_dbm else "marginal"


# ------------------------------------------------ growing the inventory

def load_observed_names(state_dir: Path) -> dict[str, dict[str, int]]:
    """SRP/DNS-SD hostnames the credentialed pipeline harvested, by extended
    address (observed-names.json: {addr: {name: sightings}}). Empty without
    credentials or before anything registered a service."""
    path = state_dir / "observed-names.json"
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    # A row that is not an object (a hand-edit, a half-restored backup)
    # has no .get, and every reader of a row asks it: the recorder could
    # not start on one. Rows are dropped, never the file.
    return {host: rec for host, rec in data.items() if isinstance(rec, dict)}


ROTATION_WINDOW_S = 15 * 60


def rotation_hints(unknown: list[dict], table: dict[str, dict], names: DeviceNames,
                   window_s: float = ROTATION_WINDOW_S) -> dict[str, dict]:
    """Which unknown addresses look like a known device's new address.

    A rotating device (Apple TV, HomePod) stops using one extended address
    and starts another within minutes. So: for every named device, the
    moment its last known address was last heard; an unknown address that
    first appeared within ``window_s`` of that moment, after which none of
    the device's known addresses were heard again while the unknown one
    kept talking, is probably the same device. Returns {unknown addr:
    {"name", "previous", "delta_s", "rotates"}} with the closest candidate,
    ``rotates`` meaning the inventory already lists several addresses."""
    devices: dict[str, list[str]] = {}
    for a, entry in names.by_addr.items():
        if entry.get("name"):
            devices.setdefault(entry["name"], []).append(a)
    hints = {}
    for item in unknown:
        born = item.get("first_seen")
        if born is None:
            continue
        best = None
        for name, addrs in devices.items():
            rows = [(table[a]["last_seen"], a) for a in addrs if a in table]
            if not rows:
                continue
            last, prev = max(rows)
            delta = born - last
            outlived = item.get("last_seen", born) > last + window_s   # the new address carried on alone
            if abs(delta) <= window_s and outlived and (best is None or abs(delta) < abs(best["delta_s"])):
                best = {"name": name, "previous": prev, "delta_s": round(delta), "rotates": len(addrs) > 1}
        if best:
            hints[item["addr"]] = best
    return hints


# A harvested hostname is a suggestion only once it has been seen this
# often: the scraper (crypto.Decryptor.harvest_names) is a regex that
# also matches random ciphertext now and then, and a real SRP name recurs
# as its lease is renewed.
MIN_SIGHTINGS = 2


def suggest_entries(unknown: list[dict], observed: dict[str, dict[str, int]],
                    hints: dict[str, dict] | None = None) -> list[dict]:
    """A devices.json entry per unknown address from a LastSeen report, ready
    to paste. The name is the most-sighted harvested hostname seen at least
    MIN_SIGHTINGS times, or blank
    (a blank name keeps the address in the unknown list until filled in);
    the note carries what the recorder knows so the entry can be matched
    to a real device (power-cycle test, OTBR's device list, ...), and a
    rotation hint (rotation_hints) when a named device fell silent as this
    address appeared."""
    out = []
    for item in unknown:
        addr = item["addr"]
        seen = observed.get(addr) or observed.get(addr.upper()) or {}
        hostnames = [n for n, count in sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))
                     if count >= MIN_SIGHTINGS]
        facts = [f"{item.get('frames', 0):,} frames"]
        if item.get("first_seen"):
            facts[-1] += " since " + time.strftime("%Y-%m-%d %H:%M", time.localtime(item["first_seen"]))
        if item.get("last_seen"):
            facts.append("last " + time.strftime("%Y-%m-%d %H:%M", time.localtime(item["last_seen"])))
        rssi = item.get("rssi_dbm")
        facts.append(f"{item.get('reception', 'unknown')} reception"
                     + (f" ({rssi} dBm)" if rssi is not None else ""))
        if hostnames:
            facts.append("advertised as " + ", ".join(hostnames[:3]))
        hint = (hints or {}).get(addr)
        if hint:
            d = hint["delta_s"]
            when = "as" if abs(d) < 60 else f"{abs(d) // 60} min {'after' if d > 0 else 'before'}"
            facts.append(f"possibly a new address of {hint['name']}"
                         f"{' (which rotates)' if hint['rotates'] else ''}: its previous address "
                         f"{hint['previous']} fell silent {when} this one appeared")
        out.append({"name": hostnames[0] if hostnames else "",
                    "extendedAddress": addr.upper(),
                    "note": "; ".join(facts)})
    return out


def read_inventory(inventory_path: Path) -> list[dict]:
    """The inventory as the commands that rewrite it (adopt, import) read
    it: every entry a device object. A missing file is an empty inventory.

    The recorder (DeviceNames) skips a stray null or bare string and keeps
    recording; a command about to rewrite the file must neither crash on
    one nor silently drop it, so this raises ValueError naming the file
    and the entry, and the person editing decides."""
    if not inventory_path.exists():
        return []
    try:
        entries = json.loads(inventory_path.read_text() or "[]")
    except ValueError as exc:
        raise ValueError(f"{inventory_path.name} is not valid JSON ({exc})") from None
    if not isinstance(entries, list):
        raise ValueError(f"{inventory_path.name} is not a JSON list")
    for i, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            what = "null" if entry is None else f"a {type(entry).__name__}"
            raise ValueError(f"{inventory_path.name}: entry {i} is {what}, not a device object "
                             f"({{\"name\": ..., \"extendedAddress\": ...}}); fix the file first")
        # An address field of the wrong type, for the same reason: a
        # rewrite would either lose that entry's addresses or fail
        # halfway through building the new file.
        shape = address_field_error(entry)
        if shape:
            raise ValueError(f"{inventory_path.name}: entry {i} ({entry.get('name') or 'unnamed'}): "
                             f"{shape}; fix the file first")
    return entries


@contextlib.contextmanager
def inventory_lock(inventory_path: Path) -> Iterator[None]:
    """Hold the inventory's lock across a read-modify-write of the file.
    `name` and `import` both take it, so two edits at once queue instead
    of the later one replacing the file with a copy that never saw the
    earlier one's change (the atomic replace protects readers from a half
    written file, not writers from each other). The lock is a file beside
    the inventory, held with flock, so it works across processes and is
    released with the process that took it."""
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    lock = inventory_path.with_name(inventory_path.name + ".lock")
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def adopt(inventory_path: Path, addr: str, name: str) -> str:
    """Add ``addr`` to the inventory under ``name`` and rewrite the file.

    A device already listed under that name gains the address in its
    `extendedAddresses` list (that is how rotating devices are recorded);
    otherwise a new entry is appended. Returns a one-line description of
    what changed. Raises ValueError for a malformed address, an empty
    name, or an address already listed under a different name (moving it
    is a decision for the person editing the file, not a side effect).
    """
    n = _norm(addr)
    if not _EXT_ADDR.match(n):
        raise ValueError(f"{addr!r} is not a 16-hex-digit extended address")
    name = name.strip()
    if not name:
        raise ValueError("a device name is required")
    with inventory_lock(inventory_path):
        return _adopt(inventory_path, n, name)


def _adopt(inventory_path: Path, n: str, name: str) -> str:
    entries = read_inventory(inventory_path)
    for entry in entries:
        if n in [_norm(a) for a in entry_addresses(entry)]:
            if (entry.get("name") or "").strip().lower() == name.lower():
                return f"{n} is already listed as {entry.get('name')!r}"
            raise ValueError(f"{n} is already listed as {entry.get('name') or '(unnamed)'!r}; "
                             f"edit {inventory_path.name} to move it")
    existing = next((e for e in entries
                     if (e.get("name") or "").strip().lower() == name.lower()), None)
    stored = n.upper()
    if existing is not None:
        addrs = list(existing.get("extendedAddresses") or [])
        if existing.get("extendedAddress"):
            addrs.insert(0, existing.pop("extendedAddress"))
        addrs.append(stored)
        existing["extendedAddresses"] = addrs
        what = f"added {n} to {existing.get('name')!r} ({len(addrs)} addresses)"
    else:
        entry = {"name": name, "extendedAddress": stored}
        entries.append(entry)
        what = f"added {name!r} = {n}"
    _write_inventory(inventory_path, entries)
    return what


def _write_inventory(inventory_path: Path, entries: list[dict]) -> None:
    """Rewrite the file whole, atomically. Callers hold inventory_lock."""
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = inventory_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(inventory_path)


def _entry_for(entries: list[dict], target: str, inventory_path: Path) -> dict:
    """The one entry a person means by an exact name (case-insensitive),
    one of its addresses, or a fragment of its name. Raises ValueError
    naming the candidates when the fragment matches several, or nothing."""
    t = target.strip()
    if not t:
        raise ValueError("a device name or address is required")
    n = _norm(t)
    hits = [e for e in entries if n in [_norm(a) for a in entry_addresses(e)]]
    if not hits:
        hits = [e for e in entries if (e.get("name") or "").strip().lower() == t.lower()]
    if not hits:
        hits = [e for e in entries if t.lower() in (e.get("name") or "").lower()]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise ValueError(f"{target!r} matches several devices: "
                         + ", ".join(sorted(str(e.get("name")) for e in hits)))
    raise ValueError(f"{target!r} is not a name or address in {inventory_path.name} (threadwatch devices lists them)")


def set_hold(inventory_path: Path, target: str, hold_s: float | None) -> str:
    """`threadwatch hold`: give the device its own hold before a warning
    (silent, or unavailable in Home Assistant, this long), or with None
    remove it so the configured default applies again. Returns a one-line
    description of what changed. Raises ValueError for a hold that is not
    more than 0 seconds, or a device the file does not list."""
    if hold_s is not None:
        bad = hold_value_error(hold_s)
        if bad:
            raise ValueError(bad)
        hold_s = int(hold_s) if float(hold_s).is_integer() else float(hold_s)     # 7200, not 7200.0, in the file
    with inventory_lock(inventory_path):
        entries = read_inventory(inventory_path)
        entry = _entry_for(entries, target, inventory_path)
        before = entry.get("hold_s")
        if hold_s is None:
            if entry.pop("hold_s", None) is None:
                return f"{entry.get('name')!r} already has the default hold"
            what = f"{entry.get('name')!r}: hold {fmt_hold(before)} -> default"
        else:
            entry["hold_s"] = hold_s
            what = f"{entry.get('name')!r}: hold {fmt_hold(hold_s)}" + (
                f" (was {fmt_hold(before)})" if isinstance(before, (int, float)) and not isinstance(before, bool)
                else "")
        _write_inventory(inventory_path, entries)
    return what


def set_mute(inventory_path: Path, target: str, mute: bool) -> str:
    """`threadwatch mute`: make the device's own trouble (device_quiet,
    ha_unavailable, poll_starvation, rssi_degradation, reboots_climbing) a
    notice, never paged and never counted toward a burst, or with False lift that. Mesh
    trouble it is part of still pages. Returns a one-line description of
    what changed."""
    with inventory_lock(inventory_path):
        entries = read_inventory(inventory_path)
        entry = _entry_for(entries, target, inventory_path)
        if mute:
            if entry.get("mute") is True:
                return f"{entry.get('name')!r} is already muted"
            entry["mute"] = True
            what = f"{entry.get('name')!r}: muted"
        else:
            if entry.pop("mute", None) is None:
                return f"{entry.get('name')!r} is not muted"
            what = f"{entry.get('name')!r}: unmuted"
        _write_inventory(inventory_path, entries)
    return what
