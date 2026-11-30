"""config.toml values that must be refused rather than quietly misread."""

import json
import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tests  # noqa: F401  (the mDNS guard, installed on a direct run too: tests/no_lan)
from threadwatch import alerts, stacks
from threadwatch import config as config_mod
from threadwatch.record import RingWriter


class InventoryIsolationTest(unittest.TestCase):
    def test_explicit_config_never_falls_back_to_another_inventory(self):
        from unittest.mock import patch

        from threadwatch.cli import _inventory_path
        from threadwatch.names import DeviceNames, adopt
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            default = root / "repo" / "config"
            default.mkdir(parents=True)
            inventory = default / "devices.json"
            original = '[{"name":"Default","extendedAddress":"0011223344556677"}]'
            inventory.write_text(original)
            (default / "config.toml").write_text("")
            other = root / "other"
            other.mkdir()
            path = other / "config.toml"
            path.write_text("")
            with patch.object(config_mod, "REPO_ROOT", root / "repo"):
                cfg = config_mod.load(path)
                self.assertEqual(_inventory_path(cfg), other / "devices.json")
                self.assertEqual(DeviceNames(cfg.devices_path).entries, [])
                adopt(_inventory_path(cfg), "8899aabbccddeeff", "Other")
                self.assertEqual(inventory.read_text(), original)
                self.assertEqual(config_mod.load(None).devices_path, inventory)
                self.assertEqual(config_mod.load(path).devices_path, other / "devices.json")
                path.write_text('[devices]\ninventory = "custom.json"\n')
                self.assertEqual(config_mod.load(path).devices_path, other / "custom.json")


class VisitorsFileTest(unittest.TestCase):
    def test_visitors_json_sits_beside_the_config_unless_pointed_elsewhere(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text("[record]\n")
            self.assertEqual(config_mod.load(path).visitors_path, Path(d).resolve() / "visitors.json")
            path.write_text('[visitors]\nfile = "phones.json"\n')
            self.assertEqual(config_mod.load(path).visitors_path, Path(d).resolve() / "phones.json")
            path.write_text('[visitors]\ninventory = "phones.json"\n')
            with self.assertRaises(ValueError):
                config_mod.load(path)


class DataDirTest(unittest.TestCase):
    """A relative data_dir names one directory per config file, not one per
    caller cwd: the recorder runs from the repo and the CLI from anywhere,
    and `status` or `snapshot` must see the recorder's data."""

    def test_a_relative_data_dir_is_relative_to_the_config_file(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as cwd:
            here = Path(d).resolve()
            path = here / "config.toml"
            path.write_text('[record]\ndata_dir = "tw-data"\n')
            old = os.getcwd()
            os.chdir(cwd)
            try:
                self.assertEqual(config_mod.load(path).data_dir, here / "tw-data")
                path.write_text('[record]\ndata_dir = "../elsewhere"\n')
                self.assertEqual(config_mod.load(path).data_dir, here.parent / "elsewhere")
                path.write_text('[record]\ndata_dir = "/srv/tw"\n')
                self.assertEqual(config_mod.load(path).data_dir, Path("/srv/tw"))
            finally:
                os.chdir(old)


class KeepGbTest(unittest.TestCase):
    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_a_positive_cap_is_bytes(self):
        self.assertEqual(self._load("[record]\nkeep_gb = 4\n").keep_bytes, 4 * 1024 ** 3)
        self.assertEqual(self._load("[record]\nkeep_gb = 0.5\n").keep_bytes, 512 * 1024 ** 2)
        self.assertIsNone(self._load("[record]\nkeep_hours = 24\n").keep_bytes)

    def test_a_negative_or_zero_cap_is_refused_not_a_ring_of_one_file(self):
        # A negative keep_bytes makes RingWriter._prune's "while total >
        # keep_bytes" true for every total: one file left at every rotation.
        for bad in ("-5", "0", "-0.1"):
            with self.assertRaises(ValueError) as cm:
                self._load(f"[record]\nkeep_gb = {bad}\n")
            self.assertIn("keep_gb", str(cm.exception))
        with self.assertRaises(ValueError):
            self._load('[record]\nkeep_gb = "lots"\n')

    def test_keep_snapshots_is_a_whole_number_of_snapshots_or_minus_one(self):
        self.assertEqual(self._load("[record]\nkeep_snapshots = 0\n").keep_snapshots, 0)
        self.assertEqual(self._load("[record]\nkeep_snapshots = -1\n").keep_snapshots, -1)
        self.assertEqual(self._load("[record]\nkeep_hours = 24\n").keep_snapshots, 4)
        for bad in ("-2", "2.5", '"four"', "true"):
            with self.assertRaises(ValueError, msg=bad) as cm:
                self._load(f"[record]\nkeep_snapshots = {bad}\n")
            self.assertIn("keep_snapshots", str(cm.exception))

    def test_the_writer_refuses_a_cap_that_would_prune_everything(self):
        with tempfile.TemporaryDirectory() as d:
            for h in ("00", "01", "02"):
                (Path(d) / f"threadwatch-20260903-{h}.pcap").write_bytes(b"x" * 1000)
            with self.assertRaises(ValueError):
                RingWriter(Path(d), keep_hours=168, dlt=0, keep_bytes=-5 * 1024 ** 3)
            self.assertEqual(len(list(Path(d).glob("*.pcap"))), 3)


class ChannelTest(unittest.TestCase):
    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_the_2_4_ghz_channels_11_to_26_and_no_other(self):
        # 802.15.4 at 2.4 GHz is channels 11-26; the dongle cannot be tuned
        # to 27, and 10 is nothing. Both ends are the radio's, not a typo.
        self.assertEqual(self._load("[network]\npan_id = 0x4e21\n").channel, 25)
        for ch in (11, 15, 25, 26):
            self.assertEqual(self._load(f"[network]\nchannel = {ch}\n").channel, ch)
        for bad in (0, 10, 27, 28, 255, -11):
            with self.assertRaises(ValueError) as cm:
                self._load(f"[network]\nchannel = {bad}\n")
            self.assertEqual(str(cm.exception), f"[network] channel must be 11-26, not {bad}")


class PanIdTest(unittest.TestCase):
    """A bad pan_id is the most likely operator mistake after channel, and
    the ValueError is the only feedback. Neither of its two messages had
    ever been produced by a test."""

    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_hex_decimal_and_the_two_ways_of_getting_it_wrong(self):
        self.assertEqual(self._load('[network]\npan_id = "0x4e21"\n').pan_id, 0x4e21)
        self.assertEqual(self._load("[network]\npan_id = 0x4e21\n").pan_id, 0x4e21)
        self.assertEqual(self._load('[network]\npan_id = "20001"\n').pan_id, 20001)
        self.assertIsNone(self._load("[network]\nchannel = 25\n").pan_id)
        for bad in ('"0x4e2g"', '"nope"', '""'):
            with self.assertRaises(ValueError, msg=bad) as cm:
                self._load(f"[network]\npan_id = {bad}\n")
            self.assertIn("pan_id must be a PAN id such as", str(cm.exception))
        # 0xffff is the broadcast PAN, so the usable range stops one short.
        self.assertEqual(self._load('[network]\npan_id = "0xfffe"\n').pan_id, 0xfffe)
        for bad, shown in (("0xffff", "0xffff"), ("0x10000", "0x10000")):
            with self.assertRaises(ValueError, msg=bad) as cm:
                self._load(f'[network]\npan_id = "{bad}"\n')
            self.assertEqual(str(cm.exception), f"[network] pan_id must be 0x0000-0xfffe, not {shown}")


class SummaryTest(unittest.TestCase):
    """[summary] hour and severity: the daily summary is the event that says
    the recorder is still watching, and both of its range messages were
    unreachable from the suite."""

    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_hour_takes_0_to_23_and_minus_one_to_disable(self):
        self.assertEqual(self._load("[network]\nchannel = 25\n").summary_hour, 8)
        for good in (-1, 0, 8, 23):
            self.assertEqual(self._load(f"[summary]\nhour = {good}\n").summary_hour, good)
        for bad in (-2, 24, 100):
            with self.assertRaises(ValueError, msg=str(bad)) as cm:
                self._load(f"[summary]\nhour = {bad}\n")
            self.assertEqual(str(cm.exception), f"[summary] hour must be 0-23, or -1 to disable, not {bad}")

    def test_severity_is_one_of_the_four_names(self):
        self.assertEqual(self._load("[network]\nchannel = 25\n").summary_severity, "notice")
        for good in ("info", "notice", "warning", "critical"):
            self.assertEqual(self._load(f'[summary]\nseverity = "{good}"\n').summary_severity, good)
        for bad in ("nope", "NOTICE", "warn"):
            with self.assertRaises(ValueError, msg=bad) as cm:
                self._load(f'[summary]\nseverity = "{bad}"\n')
            self.assertIn("severity must be info, notice, warning or critical", str(cm.exception))


class PeriodOnsetsTest(unittest.TestCase):
    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_a_whole_number_is_kept_as_an_int_and_anything_else_is_refused(self):
        # A TOML 3.0 passed the "at least 2" check and reached the detector
        # as a float, which is not a slice index: the recorder crashed at
        # the first qualifying storm rather than at start-up.
        from threadwatch.detect import Detector
        cfg = self._load("[detect]\nperiod_onsets = 3\n")
        self.assertIs(type(cfg.detector.period_onsets), int)
        self.assertEqual(cfg.detector.period_onsets, 3)
        det = Detector(cfg.detector)
        det.onsets.extend([1000.0, 1080.0, 1160.0])
        det._check_periodicity()                              # what the float used to crash
        self.assertTrue(det.storm_active)
        self.assertIs(type(self._load("[detect]\nperiod_onsets = 3.0\n").detector.period_onsets), int)
        for bad in ("2.5", "true", '"3"'):
            with self.assertRaises(ValueError) as cm:
                self._load(f"[detect]\nperiod_onsets = {bad}\n")
            self.assertIn("period_onsets must be a whole number", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            self._load("[detect]\nperiod_onsets = 1\n")
        self.assertIn("at least 2", str(cm.exception))


class DetectValuesTest(unittest.TestCase):
    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_numbers_are_coerced_and_a_quoted_number_is_refused_at_load(self):
        # A quoted "400" was copied in verbatim and raised TypeError at the
        # first window close (or, for the period and cooldown keys, at the
        # first storm): a crash-restart loop that `doctor` called fine.
        from threadwatch.detect import Detector
        cfg = self._load("[detect]\nflood_multiplier = 2\nflood_min_frames = 10.0\n"
                         "period_min_s = 30\nperiod_max_s = 90\nalert_cooldown_s = 60\n")
        self.assertIs(type(cfg.detector.flood_multiplier), float)
        self.assertIs(type(cfg.detector.flood_min_frames), int)
        self.assertEqual((cfg.detector.flood_min_frames, cfg.detector.period_min_s,
                          cfg.detector.period_max_s, cfg.detector.alert_cooldown_s), (10, 30.0, 90.0, 60.0))
        det = Detector(cfg.detector)
        for i in range(200):
            det.add_frame(1000.0 + i)                          # closes windows: what "400" used to crash
        for key, unit in (("flood_multiplier", "times the baseline"), ("flood_min_frames", "frames"),
                          ("period_min_s", "seconds"), ("period_max_s", "seconds"),
                          ("alert_cooldown_s", "seconds")):
            for bad in ('"400"', "true", "[1]"):
                with self.assertRaises(ValueError, msg=f"{key} = {bad}") as cm:
                    self._load(f"[detect]\n{key} = {bad}\n")
                self.assertIn(f"{key} must be a number of {unit}, not ", str(cm.exception))

    def test_ranges_are_checked(self):
        for text, message in (("flood_multiplier = 0", "flood_multiplier must be more than 0"),
                              ("flood_min_frames = -5", "flood_min_frames must be at least 1"),
                              ("flood_min_frames = 2.5", "flood_min_frames must be a whole number"),
                              ("period_min_s = 0", "period_min_s must be more than 0"),
                              ("period_min_s = 180\nperiod_max_s = 40",
                               "period_max_s must be more than period_min_s (180)"),
                              ("period_max_s = 40", "period_max_s must be more than period_min_s (40)"),
                              ("period_min_s = 200", "period_max_s must be more than period_min_s (200)"),
                              ("alert_cooldown_s = -1", "alert_cooldown_s must be 0 (no cooldown) or more")):
            with self.assertRaises(ValueError, msg=text) as cm:
                self._load(f"[detect]\n{text}\n")
            self.assertIn(message, str(cm.exception))
        self.assertEqual(self._load("[detect]\nalert_cooldown_s = 0\n").detector.alert_cooldown_s, 0.0)


class WrongTypeTest(unittest.TestCase):
    """A value of the wrong TOML type is refused by its [section] key.
    An array or table raised a bare TypeError from float(), int() or a
    path join, a traceback for every command, record included; a word
    where a number goes raised a ValueError that named no setting."""

    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            (Path(d) / "devices.json").write_text("{}")
            return config_mod.load(path)

    def test_numbers_and_paths_name_the_setting(self):
        for section, key, bad, message in (
                ("quiet", "silence_s", "[1800]", "[quiet] silence_s must be a number, not [1800]"),
                ("quiet", "silence_s", '"abc"', "[quiet] silence_s must be a number, not 'abc'"),
                ("web", "port", "[8080]", "[web] port must be a whole number, not [8080]"),
                ("web", "port", '"http"', "[web] port must be a whole number, not 'http'"),
                ("events", "keep_days", "{ days = 3 }", "[events] keep_days must be a whole number"),
                ("network", "channel", "[25]", "[network] channel must be a whole number"),
                ("devices", "inventory", "5", "[devices] inventory must be a path in quotes, not 5"),
                ("visitors", "file", "5", "[visitors] file must be a path in quotes, not 5"),
                ("credentials", "file", "[1]", "[credentials] file must be a path in quotes, not [1]")):
            with self.assertRaises(ValueError, msg=f"{key} = {bad}") as cm:
                self._load(f"[{section}]\n{key} = {bad}\n")
            self.assertIn(message, str(cm.exception))

    def test_a_bad_container_names_its_own_section(self):
        for section in ("otbr", "matter_boots"):
            with self.assertRaises(ValueError, msg=section) as cm:
                self._load(f'[{section}]\ncontainer = "not a name"\n')
            self.assertEqual(str(cm.exception), f"[{section}] container must be a Docker container name")

    def test_a_quoted_number_still_loads(self):
        cfg = self._load('[quiet]\nsilence_s = "600"\n[web]\nport = "8081"\n')
        self.assertEqual((cfg.quiet_s, cfg.web_port), (600.0, 8081))


class EventsKeepDaysTest(unittest.TestCase):
    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_default_a_year_zero_for_ever_negative_refused(self):
        self.assertEqual(self._load("[network]\nchannel = 25\n").events_keep_days, 365)
        self.assertEqual(self._load("[events]\nkeep_days = 0\n").events_keep_days, 0)
        self.assertEqual(self._load("[events]\nkeep_days = 30\n").events_keep_days, 30)
        with self.assertRaises(ValueError):
            self._load("[events]\nkeep_days = -1\n")

    def test_silence_s_of_zero_is_refused_rather_than_paging_every_device(self):
        # Zero is "disable" for [summary] hour (-1) and [border_routers]
        # browse_s in the same file. Here it made the quiet test true for
        # every device on every tick: 40 pages, each persisted as
        # announced, and then nothing about a real silence again.
        self.assertEqual(self._load("[quiet]\nsilence_s = 600\n").quiet_s, 600)
        for bad in ("0", "-1"):
            with self.assertRaises(ValueError, msg=bad) as cm:
                self._load(f"[quiet]\nsilence_s = {bad}\n")
            self.assertIn("[quiet] silence_s must be more than 0 seconds", str(cm.exception))

    def test_a_stall_warning_cannot_come_before_the_stall_opens(self):
        self.assertEqual(self._load("[partition]\nstall_s = 60\nwarn_s = 60\n").partition_warn_s, 60)
        with self.assertRaises(ValueError) as cm:
            self._load("[partition]\nstall_s = 60\nwarn_s = 50\n")
        self.assertIn("[partition] warn_s (50) must be at least stall_s (60)", str(cm.exception))

    def test_forget_unnamed_s_defaults_to_three_days_zero_keeps_negative_refused(self):
        self.assertEqual(self._load("[network]\nchannel = 25\n").quiet_forget_unnamed_s, 3 * 86400)
        self.assertEqual(self._load("[quiet]\nforget_unnamed_s = 0\n").quiet_forget_unnamed_s, 0)
        with self.assertRaises(ValueError) as cm:
            self._load("[quiet]\nforget_unnamed_s = -1\n")
        self.assertIn("[quiet] forget_unnamed_s must be 0", str(cm.exception))

    def test_confirm_s_defaults_to_ten_minutes_zero_pages_at_once_negative_refused(self):
        self.assertEqual(self._load("[network]\nchannel = 25\n").poll_confirm_s, 600)
        self.assertEqual(self._load("[polls]\nconfirm_s = 0\n").poll_confirm_s, 0)
        self.assertEqual(self._load("[polls]\nconfirm_s = 300\n").poll_confirm_s, 300)
        with self.assertRaises(ValueError) as cm:
            self._load("[polls]\nconfirm_s = -5\n")
        self.assertEqual(str(cm.exception), "[polls] confirm_s must be 0 (page at once) or more, not -5")

    def test_the_key_generation_settings_take_finite_non_negative_values(self):
        cfg = self._load("[network]\nchannel = 25\n")
        self.assertEqual((cfg.key_confirm_s, cfg.key_fresh_s, cfg.key_census_delay_s, cfg.key_rearm_s,
                          cfg.key_rotation_hours), (900, 1800, 3600, 3600, None))
        cfg = self._load("[keys]\nconfirm_s = 0\ncensus_delay_s = 0\nrearm_s = 0\nrotation_hours = 672\n")
        self.assertEqual((cfg.key_confirm_s, cfg.key_census_delay_s, cfg.key_rearm_s, cfg.key_rotation_hours),
                         (0, 0, 0, 672))
        for key in ("confirm_s", "census_delay_s", "rearm_s"):
            for bad in ("-1", "nan", "inf"):
                with self.subTest(key=key, bad=bad), self.assertRaises(ValueError) as cm:
                    self._load(f"[keys]\n{key} = {bad}\n")
                self.assertIn(f"[keys] {key} must be", str(cm.exception))
        # A stale reading judged as current is a device wrongly behind, and
        # a fresh_s of zero judges nothing at all; a rotation time of zero
        # would call every rotation early.
        for key, bad in (("fresh_s", "0"), ("fresh_s", "-5"), ("fresh_s", "nan"),
                         ("rotation_hours", "0"), ("rotation_hours", "-1"), ("rotation_hours", "inf")):
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError) as cm:
                self._load(f"[keys]\n{key} = {bad}\n")
            self.assertIn(f"[keys] {key} must be", str(cm.exception))
            if bad not in ("nan", "inf"):
                self.assertIn("more than 0", str(cm.exception))

    def test_otbr_device_is_unset_by_default_and_takes_a_name_only(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "devices.json").write_text("[]")

            def load(text):
                (d / "config.toml").write_text(text)
                return config_mod.load(d / "config.toml")
            self.assertIsNone(load("[network]\nchannel = 25\n").key_otbr_device)
            self.assertEqual(load('[keys]\notbr_device = "Hall Border Router"\n').key_otbr_device,
                             "Hall Border Router")
            for bad in ('""', '"  "', "7", "true", '["Hall Border Router"]'):
                with self.subTest(bad=bad), self.assertRaises(ValueError) as cm:
                    load(f"[keys]\notbr_device = {bad}\n")
                self.assertIn("[keys] otbr_device must be an inventory name", str(cm.exception))

    def test_the_ha_logs_settings_are_off_by_default_and_checked_for_shape(self):
        cfg = self._load("[network]\nchannel = 25\n")
        self.assertEqual((cfg.ha_logs_enabled, cfg.ha_logs_addons, cfg.ha_logs_max_hours, cfg.ha_logs_read_timeout_s,
                          cfg.ha_logs_deadline_s, cfg.ha_logs_retry, cfg.ha_logs_archive),
                         (False, ["core_openthread_border_router", "core_matter_server"], 12, 30, 900, True, False))
        cfg = self._load('[ha_logs]\nenabled = true\naddons = ["core_matter_server"]\nmax_hours = 6\n')
        self.assertEqual((cfg.ha_logs_enabled, cfg.ha_logs_addons, cfg.ha_logs_max_hours),
                         (True, ["core_matter_server"], 6))
        for body, want in (('addons = ["Core OTBR"]', "add-on slugs"),
                           ('addons = "core_matter_server"', "add-on slugs"),
                           ('addons = [1]', "add-on slugs"),
                           ('enabled = "yes"', "must be true or false"),
                           ('retry = 1', "must be true or false"),
                           ('max_hours = 0', "must be more than 0"),
                           ('max_hours = -3', "must be more than 0"),
                           ('deadline_s = nan', "must be a finite number"),
                           ('read_timeout_s = inf', "must be a finite number"),
                           ('timeout = 5', "unknown key 'timeout' in [ha_logs]")):
            with self.subTest(body=body), self.assertRaises(ValueError) as cm:
                self._load(f"[ha_logs]\n{body}\n")
            self.assertIn(want, str(cm.exception))

    def test_the_ha_availability_settings_are_off_by_default_and_checked(self):
        cfg = self._load("[network]\nchannel = 25\n")
        self.assertEqual((cfg.ha_availability_enabled, cfg.ha_availability_poll_s,
                          cfg.ha_availability_hold_s, cfg.ha_availability_burst_devices,
                          cfg.ha_availability_burst_window_s, cfg.ha_availability_burst_hold_s,
                          cfg.ha_availability_rearm_s, cfg.ha_availability_registry_refresh_s),
                         (False, 60, 600, 3, 600, 120, 3600, 3600))
        cfg = self._load("[ha_availability]\nenabled = true\nhold_s = 0\nrearm_s = 0\nburst_devices = 2\n")
        self.assertEqual((cfg.ha_availability_enabled, cfg.ha_availability_hold_s, cfg.ha_availability_rearm_s,
                          cfg.ha_availability_burst_devices), (True, 0, 0, 2))
        for body, want in (('enabled = "on"', "must be true or false"),
                           ('poll_s = 0', "must be more than 0"),
                           ('poll_s = nan', "must be a finite number"),
                           ('hold_s = -1', "must be 0 or more"),
                           ('hold_s = inf', "must be a finite number"),
                           ('burst_window_s = 0', "must be more than 0"),
                           ('burst_hold_s = -5', "must be 0 or more"),
                           ('rearm_s = -1', "must be 0 or more"),
                           ('registry_refresh_s = 0', "must be more than 0"),
                           ('burst_devices = 1', "2 or more"),
                           ('burst_devices = 2.5', "2 or more"),
                           ('burst_devices = true', "2 or more"),
                           ('mute = true', "unknown key 'mute' in [ha_availability]"),
                           ('settings = "holds.json"', "unknown key 'settings' in [ha_availability]")):
            with self.subTest(body=body), self.assertRaises(ValueError) as cm:
                self._load(f"[ha_availability]\n{body}\n")
            self.assertIn(want, str(cm.exception))

    def test_retransmission_confirm_s_defaults_to_five_minutes_zero_at_once_negative_refused(self):
        self.assertEqual(self._load("[network]\nchannel = 25\n").retrans_confirm_s, 300)
        self.assertEqual(self._load("[retransmissions]\nconfirm_s = 0\n").retrans_confirm_s, 0)
        self.assertEqual(self._load("[retransmissions]\nconfirm_s = 120\n").retrans_confirm_s, 120)
        with self.assertRaises(ValueError) as cm:
            self._load("[retransmissions]\nconfirm_s = -1\n")
        self.assertEqual(str(cm.exception),
                         "[retransmissions] confirm_s must be 0 (page at the first minute) or more, not -1")


class ReadOnlyStateDirTest(unittest.TestCase):
    """The web container mounts data/ read-only; before capture has run
    there is no state directory, and a reader must not die creating it."""

    def test_a_state_dir_that_cannot_be_created_is_a_path_not_a_crash(self):
        import os
        import stat

        from threadwatch.config import Config
        from threadwatch.web import Site
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / "data"
            data.mkdir()
            os.chmod(data, stat.S_IRUSR | stat.S_IXUSR)      # data:ro, no state/ yet
            try:
                if os.access(data, os.W_OK):
                    self.skipTest("running as root: directory permissions do not bind")
                cfg = Config(data_dir=data)
                self.assertEqual(cfg.state_dir, data / "state")   # no EROFS/EACCES out of the property
                self.assertFalse(cfg.state_dir.exists())
                site = Site(cfg)
                for path in ("/", "/status", "/devices", "/api/status"):
                    code, _ctype, body = site.respond(path)
                    self.assertEqual(code, 200, path)
                self.assertIn(b"has not run here", site.respond("/status")[2])
            finally:
                os.chmod(data, stat.S_IRWXU)


class ExampleConfigTest(unittest.TestCase):
    """config/config.example.toml is the documentation: what users copy to
    config.toml. A key renamed in config.load and not here hands the first
    person to follow the docs a recorder on defaults, silently. So: the
    example parses, every setting it states lands where load() reads it,
    every setting it shows commented out loads too, and there is no key in
    it that load() does not read."""

    EXAMPLE = Path(__file__).resolve().parent.parent / "config" / "config.example.toml"

    # (table, key) in the example -> the Config attribute, the value the
    # example states, and a different value to prove the key is read.
    SETTINGS = {
        ("network", "channel"): ("channel", 25, 15),
        ("network", "pan_id"): ("pan_id", 0x4e21, 0x1234),
        ("record", "serial_port"): ("serial_port", "/dev/ttyACM0", "/dev/ttyUSB3"),
        ("record", "data_dir"): ("data_dir", Path("~/threadwatch-data").expanduser(), Path("/srv/tw")),
        ("record", "keep_hours"): ("keep_hours", 168, 24),
        ("record", "keep_gb"): ("keep_bytes", 4 * 1024 ** 3, 2 * 1024 ** 3),
        ("record", "snapshot_on_key_advance"): ("snapshot_on_key_advance", True, False),
        ("record", "snapshot_on_critical"): ("snapshot_on_critical", True, False),
        ("record", "keep_snapshots"): ("keep_snapshots", 4, 9),
        ("record", "radios"): ("radios", [{"label": "hub", "serial": "0123456789ABCDEF",
                                           "placement": "next to the border router"},
                                          {"label": "annex", "serial": "FEDCBA9876543210",
                                           "placement": "upstairs landing, on a 5 m extension"},
                                          {"label": "attic", "serial": None, "source": "tcp",
                                           "listen": "192.0.2.10:9154", "placement": "attic, the second Pi"}],
                               [{"label": "one", "serial": "AA"}]),
        ("devices", "inventory"): ("devices_path", "devices.json", "other.json"),
        ("visitors", "file"): ("visitors_path", "visitors.json", "phones.json"),
        ("quiet", "silence_s"): ("quiet_s", 1800, 600),
        ("quiet", "min_rssi_dbm"): ("quiet_min_rssi_dbm", -82, -70),
        ("quiet", "forget_unnamed_s"): ("quiet_forget_unnamed_s", 259200, 86400),
        ("polls", "rearm_s"): ("poll_rearm_s", 3600, 120),
        ("polls", "confirm_s"): ("poll_confirm_s", 600, 120),
        ("keys", "confirm_s"): ("key_confirm_s", 900, 120),
        ("keys", "fresh_s"): ("key_fresh_s", 1800, 600),
        ("keys", "census_delay_s"): ("key_census_delay_s", 3600, 60),
        ("keys", "rearm_s"): ("key_rearm_s", 3600, 120),
        ("keys", "rotation_hours"): ("key_rotation_hours", 672, 24),
        ("keys", "otbr_device"): ("key_otbr_device", "Hall Border Router", "Attic Router"),
        # The example's table, parsed; the other value is a one-entry table.
        ("keys", "stacks"): ("key_stacks", stacks.parse(tomllib.loads(EXAMPLE.read_text())["keys"]["stacks"]),
                             {"models": {}, "devices": {"Hall Router": ("unknown", None)}}),
        ("otbr", "enabled"): ("otbr_enabled", False, True),
        ("otbr", "ssh_target"): ("otbr_ssh_target", "hassio@homeassistant.local", "admin@ha"),
        ("otbr", "ssh_port"): ("otbr_ssh_port", 2222, 22),
        ("otbr", "container"): ("otbr_container", "app_core_openthread_border_router", "otbr"),
        ("otbr", "ssh_identity_file"): ("otbr_ssh_identity_file", "~/.ssh/threadwatch_otbr", "/tmp/test-identity"),
        ("otbr", "sudo"): ("otbr_sudo", True, False),
        ("otbr", "poll_s"): ("otbr_poll_s", 600, 900),
        ("matter_boots", "enabled"): ("boots_enabled", False, True),
        ("matter_boots", "container"): ("boots_container", "app_core_matter_server", "matter"),
        ("matter_boots", "poll_s"): ("boots_poll_s", 3600, 900),
        ("ha_logs", "enabled"): ("ha_logs_enabled", True, False),
        ("ha_logs", "addons"): ("ha_logs_addons", ["core_openthread_border_router", "core_matter_server"],
                                ["core_matter_server"]),
        ("ha_logs", "max_hours"): ("ha_logs_max_hours", 12, 6),
        ("ha_logs", "read_timeout_s"): ("ha_logs_read_timeout_s", 30, 5),
        ("ha_logs", "deadline_s"): ("ha_logs_deadline_s", 900, 60),
        ("ha_logs", "retry"): ("ha_logs_retry", True, False),
        ("ha_logs", "archive"): ("ha_logs_archive", False, True),
        ("ha_availability", "enabled"): ("ha_availability_enabled", True, False),
        ("ha_availability", "poll_s"): ("ha_availability_poll_s", 60, 30),
        ("ha_availability", "hold_s"): ("ha_availability_hold_s", 600, 120),
        ("ha_availability", "burst_devices"): ("ha_availability_burst_devices", 3, 4),
        ("ha_availability", "burst_window_s"): ("ha_availability_burst_window_s", 600, 300),
        ("ha_availability", "burst_hold_s"): ("ha_availability_burst_hold_s", 120, 60),
        ("ha_availability", "rearm_s"): ("ha_availability_rearm_s", 3600, 120),
        ("ha_availability", "registry_refresh_s"): ("ha_availability_registry_refresh_s", 3600, 600),
        ("retransmissions", "confirm_s"): ("retrans_confirm_s", 300, 60),
        ("partition", "stall_s"): ("partition_stall_s", 60, 45),
        ("partition", "warn_s"): ("partition_warn_s", 100, 90),
        ("partition", "settle_s"): ("partition_settle_s", 30, 0),
        ("rejoins", "wave_s"): ("rejoin_wave_s", 60, 0),
        ("rejoins", "wave_devices"): ("rejoin_wave_devices", 3, 5),
        ("srp", "refusals"): ("srp_refusals", 3, 1),
        ("srp", "grace_s"): ("srp_grace_s", 60, 0),
        ("link", "drop_db"): ("link_drop_db", 8, 3),
        ("link", "hold_s"): ("link_hold_s", 1800, 120),
        ("summary", "hour"): ("summary_hour", 8, 6),
        ("summary", "severity"): ("summary_severity", "notice", "warning"),
        ("detect", "flood_multiplier"): ("detector.flood_multiplier", 3.0, 2.5),
        ("detect", "flood_min_frames"): ("detector.flood_min_frames", 400, 100),
        ("detect", "period_min_s"): ("detector.period_min_s", 40.0, 20.0),
        ("detect", "period_max_s"): ("detector.period_max_s", 180.0, 90.0),
        ("detect", "period_onsets"): ("detector.period_onsets", 3, 4),
        ("detect", "alert_cooldown_s"): ("detector.alert_cooldown_s", 1800.0, 60.0),
        ("detect", "confirm_s"): ("detector.confirm_s", 600, 0),
        ("border_routers", "browse_s"): ("border_router_browse_s", 600, 30),
        ("border_routers", "rotation"): ("border_router_rotation", "corroborated", "trusted"),
        ("events", "keep_days"): ("events_keep_days", 365, 7),
        ("web", "bind"): ("web_bind", "127.0.0.1", "0.0.0.0"),
        ("web", "port"): ("web_port", 8080, 9090),
        ("credentials", "file"): ("credentials_path", "credentials.toml", "creds.toml"),
        ("relay", "to"): ("relay_to", "192.0.2.10:9154", "192.0.2.11:9155"),
        ("relay", "label"): ("relay_label", "attic", "annex"),
    }
    # Read verbatim into alerts_raw / heartbeats_raw and built by alerts.py.
    RAW = {("alerts", "sinks"), ("heartbeats",)}
    # Keys the example may carry that config.load does not read. Empty:
    # network_name was the only one, and it was removed rather than
    # documented, since setting it did nothing at all.
    IGNORED = set()

    @staticmethod
    def _uncommented(text):
        """The example with every commented-out setting switched on."""
        import re
        return "".join(re.sub(r"^# (?=\[\[|[a-z_]+ = )", "", line) for line in text.splitlines(keepends=True))

    @staticmethod
    def _keys(raw):
        out = set()
        for table, body in raw.items():
            if isinstance(body, list):
                out.add((table,))
            else:
                out.update((table, k) for k in body)
        return out

    def _load(self, d, text):
        (d / "config.toml").write_text(text)
        return config_mod.load(d / "config.toml")

    def _value(self, cfg, attr, spec_value, d):
        got = cfg
        for part in attr.split("."):
            got = getattr(got, part)
        if attr in ("devices_path", "visitors_path", "credentials_path"):
            return got, (d / spec_value).resolve()
        if attr == "radios":
            from dataclasses import asdict
            defaults = {"placement": "", "source": "usb", "listen": None}
            return [asdict(r) for r in got], [{**defaults, **r} for r in spec_value]
        return got, spec_value

    def test_every_setting_in_the_example_is_one_load_reads(self):
        import tomllib
        text = self.EXAMPLE.read_text()
        shipped, full = tomllib.loads(text), tomllib.loads(self._uncommented(text))
        self.assertEqual(self._keys(shipped) | self._keys(full), set(self.SETTINGS) | self.RAW | self.IGNORED)
        for (table, key), (attr, _stated, other) in self.SETTINGS.items():
            with self.subTest(table=table, key=key), tempfile.TemporaryDirectory() as d:
                d = Path(d)
                value = f"0x{other:x}" if key == "pan_id" else other
                if key == "keep_gb":
                    value = other // 1024 ** 3
                body = f"[{table}]\n{key} = {json.dumps(str(value) if isinstance(value, Path) else value)}\n"
                if (table, key) == ("otbr", "enabled"):
                    body += 'ssh_target = "test@ha"\n'
                if (table, key) == ("matter_boots", "enabled"):
                    body += '[otbr]\nssh_target = "test@ha"\n'
                if table == "relay":           # one without the other is refused
                    body += 'label = "attic"\n' if key == "to" else 'to = "h:1"\n'
                if key == "stacks":            # nested tables, which JSON cannot spell either
                    body = '[keys.stacks.devices]\n"Hall Router" = "unknown"\n'
                if key == "radios":            # an array of tables, which JSON cannot spell
                    body = "".join(f"[[record.radios]]\nlabel = {json.dumps(r['label'])}\n"
                                   f"serial = {json.dumps(r['serial'])}\n" for r in value)
                got, want = self._value(self._load(d, body), attr, other, d)
                self.assertEqual(got, want)

    def test_the_example_as_shipped_loads_with_every_value_it_states(self):
        import tomllib
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            text = self.EXAMPLE.read_text()
            cfg = self._load(d, text)
            for (table, key), (attr, stated, _other) in self.SETTINGS.items():
                if key not in tomllib.loads(text).get(table, {}):
                    continue                                   # commented out as shipped
                with self.subTest(table=table, key=key):
                    got, want = self._value(cfg, attr, stated, d)
                    self.assertEqual(got, want)
            self.assertEqual((cfg.pan_id, cfg.keep_bytes, cfg.credentials_path), (None, None, None))
            self.assertEqual((cfg.alerts_raw, cfg.heartbeats_raw), ({}, []))
            self.assertEqual(alerts.build_sinks(cfg.alerts_raw, print), [])
            self.assertEqual(alerts.build_heartbeats(cfg.heartbeats_raw, print), [])

    def test_every_commented_out_setting_in_the_example_loads_too(self):
        os.environ["NTFY_TOKEN"], os.environ["GATUS_THREADWATCH_TOKEN"] = "tk_ntfy", "tk_gatus"
        self.addCleanup(lambda: [os.environ.pop(k) for k in ("NTFY_TOKEN", "GATUS_THREADWATCH_TOKEN")])
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            # serial_port and radios exclude each other, and so do radios and
            # [relay], so the everything-on load leaves serial_port and the
            # [relay] section out; both are proven read above.
            text = self._uncommented(self.EXAMPLE.read_text()).replace('\nserial_port = ', '\n# serial_port = ')
            start = text.index("\n[relay]\n")
            text = text[:start] + text[text.index("\n[", start + 1):]
            cfg = self._load(d, text)
            for (table, key), (attr, stated, _other) in self.SETTINGS.items():
                if key == "serial_port" or table == "relay":
                    continue
                with self.subTest(table=table, key=key):
                    got, want = self._value(cfg, attr, stated, d)
                    self.assertEqual(got, want)
            logs = []
            sinks = alerts.build_sinks(cfg.alerts_raw, logs.append)
            self.assertEqual(logs, [])
            self.assertEqual([(s.name, type(s).__name__) for s in sinks],
                             [("home-assistant", "HttpSink"), ("phone", "HttpSink"),
                              ("local-script", "CommandSink")])
            self.assertEqual(sinks[1].headers["Authorization"], "Bearer tk_ntfy")
            self.assertEqual((sinks[0].min_severity, sinks[0].cooldown_s), (2, 300.0))
            self.assertEqual(sinks[2].command, ["/usr/local/bin/my-alert.sh"])
            self.assertEqual((sinks[0].events, sinks[0].ignore_events), (None, frozenset({"poll_starvation"})))
            self.assertEqual((sinks[1].events, sinks[1].ignore_events),
                             (frozenset({"device_quiet", "credentials_stale", "phase_locked_storm"}), frozenset()))
            beats = alerts.build_heartbeats(cfg.heartbeats_raw, logs.append)
            self.assertEqual(logs, [])
            self.assertEqual([(b.name, b.interval_s) for b in beats], [("gatus", 60.0)])
            self.assertIn("success=false", beats[0].failure_url)
            self.assertEqual(beats[0].headers["Authorization"], "Bearer tk_gatus")


class RevisionTest(unittest.TestCase):
    """Which code a process is running, which is what a deploy asks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self._real_root, config_mod.REPO_ROOT = config_mod.REPO_ROOT, self.root
        self._real_running = list(config_mod._running)
        config_mod._running.clear()

    def tearDown(self):
        config_mod.REPO_ROOT = self._real_root
        config_mod._running[:] = self._real_running
        self.tmp.cleanup()

    def test_the_running_revision_does_not_move_when_the_checkout_does(self):
        # A daemon runs the code it imported. Re-reading HEAD on every
        # status write made a `git pull` under a running recorder claim the
        # newly deployed commit while the old code was still recording -
        # the opposite of what the line is for.
        (self.root / config_mod.REVISION_FILE).write_text("old-code\n")
        self.assertEqual(config_mod.running_commit(), "old-code")
        (self.root / config_mod.REVISION_FILE).write_text("new-checkout\n")
        self.assertEqual(config_mod.repo_commit(), "new-checkout")     # the checkout moved
        self.assertEqual(config_mod.running_commit(), "old-code")      # this process did not

    def test_a_deploy_without_a_git_says_what_it_copied(self):
        # rsync ships no .git, so without the file push-to-host.sh writes
        # there is nothing at all to say which code the host holds.
        self.assertIsNone(config_mod.repo_commit())
        (self.root / config_mod.REVISION_FILE).write_text("abc1234+\nignored second line\n")
        self.assertEqual(config_mod.repo_commit(), "abc1234+")
        (self.root / config_mod.REVISION_FILE).write_text("\n")
        self.assertIsNone(config_mod.repo_commit())

    def test_a_revision_file_wins_over_a_stale_git_directory(self):
        # The Pi was cloned once and rsynced ever since: its .git is the
        # original clone's, git is not installed there, and the REVISION
        # each push writes was ignored because .git existed.
        (self.root / ".git").mkdir()
        self.assertIsNone(config_mod.repo_commit())                # a .git nothing can read
        (self.root / config_mod.REVISION_FILE).write_text("93248a7\n")
        self.assertEqual(config_mod.repo_commit(), "93248a7")

    def test_uncommitted_edits_are_marked_on_the_checkout_commit(self):
        # push-to-host.sh ships an uncommitted edit to a tracked file, so
        # the commit alone does not describe what is running.
        import subprocess
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
        run = lambda *a: subprocess.run(["git", "-C", str(self.root), *a], env=env,
                                        capture_output=True, check=True)
        run("init", "-q")
        (self.root / "f.txt").write_text("one\n")
        run("add", "f.txt")
        run("commit", "-qm", "first")
        clean = config_mod.repo_commit()
        self.assertTrue(clean and not clean.endswith("+"))
        (self.root / "f.txt").write_text("two\n")
        self.assertEqual(config_mod.repo_commit(), clean + "+")


class UnknownNamesTest(unittest.TestCase):
    """A name load() does not read is a typo or a setting from another
    version, and tomllib parses both without complaint. Ignored, the
    recorder runs on defaults: the ring keeps the wrong number of hours,
    the snapshot never happens, and nothing says so until the packets are
    wanted and gone. Rejected at load, the recorder refuses to start and
    names the file."""

    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_an_unknown_section_is_refused_and_the_file_is_named(self):
        with self.assertRaises(ValueError) as e:
            self._load("[recording]\nkeep_hours = 100\n")
        self.assertIn("unknown section [recording]", str(e.exception))
        self.assertIn("config.toml", str(e.exception))

    def test_a_mistyped_key_is_refused_and_the_section_lists_what_it_takes(self):
        with self.assertRaises(ValueError) as e:
            self._load("[record]\nkeep_file = 100\n")
        self.assertIn("unknown key 'keep_file' in [record]", str(e.exception))
        self.assertIn("keep_hours", str(e.exception))

    def test_a_section_written_as_a_bare_value_is_refused_not_crashed_on(self):
        with self.assertRaises(ValueError) as e:
            self._load("web = 8080\n")
        self.assertIn("[web]", str(e.exception))

    def test_alerts_and_heartbeats_keep_their_own_shape(self):
        # alerts.py validates sinks where an unbuildable one can be logged
        # instead of stopping the recorder from starting, so config.load
        # must not second-guess their keys.
        cfg = self._load('[alerts]\n[[alerts.sinks]]\nname = "s"\ntype = "http"\n'
                         'url = "http://x"\nwhatever = 1\n\n[[heartbeats]]\n'
                         'name = "h"\nurl = "http://y"\nanything = 2\n')
        self.assertEqual(cfg.alerts_raw["sinks"][0]["whatever"], 1)
        self.assertEqual(cfg.heartbeats_raw[0]["anything"], 2)

    def test_alerts_takes_only_sinks(self):
        # The single webhook_url form is gone; a file still carrying it
        # must say so rather than start with no alerts at all.
        for line in ('webhook_url = "http://x"', 'min_severity = "warning"'):
            with self.subTest(line=line), self.assertRaises(ValueError) as e:
                self._load(f"[alerts]\n{line}\n")
            self.assertIn(f"unknown key '{line.split()[0]}' in [alerts]", str(e.exception))

    def test_the_quiet_split_that_silence_s_replaced_is_gone(self):
        # Dropped rather than carried: nothing on any host still writes
        # them, and an old file saying end_device_s now says so loudly
        # instead of quietly setting a window it does not name.
        with self.assertRaises(ValueError) as e:
            self._load("[quiet]\nend_device_s = 900\n")
        self.assertIn("unknown key 'end_device_s' in [quiet]", str(e.exception))

    def test_config_load_and_the_example_agree_on_what_exists(self):
        """SECTIONS and ExampleConfigTest.SETTINGS are the same schema written
        twice. Renaming a key in one and not the other puts the loader and
        the documentation out of step, which is the failure this whole check
        exists to prevent."""
        documented = {(t, k) for t, k in ExampleConfigTest.SETTINGS}
        documented |= {p for p in ExampleConfigTest.RAW if len(p) == 2}
        loaded = {(section, key)
                  for section, keys in config_mod.SECTIONS.items() if keys
                  for key in keys}
        self.assertEqual(loaded, documented)
        opaque = {s for s, keys in config_mod.SECTIONS.items() if keys is None}
        self.assertEqual(opaque, {"heartbeats"})


class RadiosTest(unittest.TestCase):
    """[record] radios: every dongle by serial, or nothing at all."""

    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    TWO = ('[record]\n[[record.radios]]\nlabel = "hub"\nserial = "0123456789abcdef"\nplacement = "by the router"\n'
           '[[record.radios]]\nlabel = "annex"\nserial = "FEDCBA9876543210"\n')

    def test_radios_load_in_order_with_serials_upper_cased(self):
        cfg = self._load(self.TWO)
        self.assertEqual([(r.label, r.serial, r.placement) for r in cfg.radios],
                         [("hub", "0123456789ABCDEF", "by the router"), ("annex", "FEDCBA9876543210", "")])
        self.assertIsNone(cfg.serial_port)
        self.assertEqual(self._load("[record]\nkeep_hours = 24\n").radios, [])

    def test_a_tcp_radio_needs_a_listen_address_and_may_carry_a_serial(self):
        cfg = self._load('[record]\n[[record.radios]]\nlabel = "hub"\nserial = "AA"\n'
                         '[[record.radios]]\nlabel = "annex"\nsource = "tcp"\nlisten = "192.0.2.10:9154"\n'
                         '[[record.radios]]\nlabel = "attic"\nsource = "tcp"\nlisten = "[::1]:9155"\nserial = "cc"\n')
        self.assertEqual([(r.label, r.source, r.listen, r.serial) for r in cfg.radios],
                         [("hub", "usb", None, "AA"), ("annex", "tcp", "192.0.2.10:9154", None),
                          ("attic", "tcp", "[::1]:9155", "CC")])
        for what, text in {
            "tcp without listen": '[record]\n[[record.radios]]\nlabel = "a"\nsource = "tcp"\n',
            "listen without a port": '[record]\n[[record.radios]]\nlabel = "a"\nsource = "tcp"\nlisten = "host"\n',
            "a port out of range": '[record]\n[[record.radios]]\nlabel = "a"\nsource = "tcp"\nlisten = "h:70000"\n',
            "listen on a usb radio": '[record]\n[[record.radios]]\nlabel = "a"\nserial = "AA"\nlisten = "h:1"\n',
            "an unknown source": '[record]\n[[record.radios]]\nlabel = "a"\nsource = "ble"\nserial = "AA"\n',
            "the same listen twice": '[record]\n[[record.radios]]\nlabel = "a"\nsource = "tcp"\nlisten = "h:1"\n'
                                     '[[record.radios]]\nlabel = "b"\nsource = "tcp"\nlisten = "h:1"\n',
        }.items():
            with self.subTest(what), self.assertRaises(ValueError) as cm:
                self._load(text)
            self.assertIn("radios", str(cm.exception), what)

    def test_what_is_refused(self):
        cases = {
            "serial_port with radios": '[record]\nserial_port = "/dev/ttyACM0"\n'
                                       '[[record.radios]]\nlabel = "a"\nserial = "1"\n',
            "not an array of tables": '[record]\nradios = "hub"\n',
            "a label that is not a file-name-safe word": '[record]\n[[record.radios]]\nlabel = "Hub"\nserial = "1"\n',
            "a label too long": '[record]\n[[record.radios]]\nlabel = "abcdefghijklmnopq"\nserial = "1"\n',
            "no serial": '[record]\n[[record.radios]]\nlabel = "hub"\n',
            "a serial with spaces": '[record]\n[[record.radios]]\nlabel = "hub"\nserial = "01 23"\n',
            "a duplicate label": '[record]\n[[record.radios]]\nlabel = "hub"\nserial = "1"\n'
                                 '[[record.radios]]\nlabel = "hub"\nserial = "2"\n',
            "a duplicate serial, case-blind": '[record]\n[[record.radios]]\nlabel = "hub"\nserial = "ab"\n'
                                              '[[record.radios]]\nlabel = "annex"\nserial = "AB"\n',
            "an unknown key": '[record]\n[[record.radios]]\nlabel = "hub"\nserial = "1"\nport = "/dev/x"\n',
            "a placement that is not text": '[record]\n[[record.radios]]\nlabel = "hub"\nserial = "1"\nplacement = 3\n',
        }
        for what, text in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as cm:
                self._load(text)
            self.assertIn("radios", str(cm.exception), what)


class RelayTest(unittest.TestCase):
    """[relay]: this host streams its dongle to a recorder elsewhere."""

    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.toml"
            path.write_text(text)
            return config_mod.load(path)

    def test_to_and_label_load_and_their_absence_is_a_recorder(self):
        cfg = self._load('[relay]\nto = "192.0.2.10:9154"\nlabel = "attic"\n')
        self.assertEqual((cfg.relay_to, cfg.relay_label), ("192.0.2.10:9154", "attic"))
        self.assertEqual(self._load('[relay]\nto = "[::1]:9154"\nlabel = "a"\n').relay_to, "[::1]:9154")
        for text in ("[network]\nchannel = 15\n", "[relay]\n"):
            cfg = self._load(text)
            self.assertEqual((cfg.relay_to, cfg.relay_label), (None, None), text)

    def test_what_is_refused(self):
        cases = {
            "no to": '[relay]\nlabel = "attic"\n',
            "no label": '[relay]\nto = "h:9154"\n',
            "to without a port": '[relay]\nto = "h"\nlabel = "attic"\n',
            "a port out of range": '[relay]\nto = "h:70000"\nlabel = "attic"\n',
            "a label that is not a file-name-safe word": '[relay]\nto = "h:1"\nlabel = "Attic"\n',
            "an unknown key": '[relay]\nto = "h:1"\nlabel = "a"\nserial = "AA"\n',
            "radios beside it": '[relay]\nto = "h:1"\nlabel = "a"\n'
                                '[record]\n[[record.radios]]\nlabel = "hub"\nserial = "1"\n',
        }
        for what, text in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as cm:
                self._load(text)
            self.assertIn("relay", str(cm.exception), what)


if __name__ == "__main__":
    unittest.main()
