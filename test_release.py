import json
import shutil
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from email.message import Message
from http.client import IncompleteRead
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from unittest.mock import patch

import configuration
import prm_release as release
import rule_changes
from schedule import MARKER_ZONE, SLOT_FORMAT, due_slot, mark_attempt, publish_slot
import verify_release


ROLES = {"proxy": "🛡️ 默认代理", "media": "🎬 媒体", "games": "🎮 游戏", "domestic_ip": "domestic-ip"}
GEO = {
    "GeoSite.dat": {"method": "github", "repository": "Loyalsoldier/v2ray-rules-dat", "branch": "release",
                    "path": "geosite.dat", "license": None},
    "GeoIP.dat": {"method": "github", "repository": "v2fly/geoip", "branch": "release",
                  "path": "geoip.dat", "license": "CC BY-SA 4.0"},
    **{name: {"method": "db-ip", "kind": kind, "license": "CC BY 4.0"} for name, kind in configuration.DB_IP.items()},
}


def geo_metadata():
    return {name: release.geo_record(definition, "a" * 40 if name.endswith(".dat") else "2026-11")
            for name, definition in GEO.items()}


def bundle(**entries):
    return {
        "rule-providers": {name: {"payload": payload} for name, payload in entries.items()},
        "rules": [f"RULE-SET,{name},{name}" for name in entries] + ["MATCH,fallback"],
    }


class ScheduleTests(unittest.TestCase):
    def test_attempt_does_not_advance_unsettled_slot(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / "pending.json").write_text("{}")
            mark_attempt(state, "2026-11-26T05:30")
            self.assertFalse((state / ".scheduled-slot").exists())
            (state / "pending.json").unlink()
            (state / "pending-prm-config.json").write_text("{}")
            mark_attempt(state, "2026-11-26T05:30")
            self.assertFalse((state / ".scheduled-slot").exists())
            (state / "pending-prm-config.json").unlink()
            mark_attempt(state, "2026-11-26T05:30")
            self.assertEqual((state / ".scheduled-slot").read_text().strip(), "2026-11-26T05:30")

    def test_publish_returns_same_slot_recovery_without_fetching_or_replaying(self):
        slot = "2026-11-26T05:30"
        settled = {"slot_marker": slot, "status": "published", "settled_candidate": "fixture"}
        report = {"slot_marker": slot, "action": "publish"}
        with patch.object(release, "recover", return_value=settled):
            self.assertEqual(release.run("publish", None, None, report), "published")
        self.assertEqual(report, settled)

    def test_transient_failures_retry_once_and_review_does_not(self):
        stop = SimpleNamespace(wait=lambda seconds: False)
        temporary = SimpleNamespace(returncode=release.TEMPORARY_FAILURE)
        with (
            patch("schedule.subprocess.run", return_value=temporary) as run,
            patch.object(release, "api", return_value=None),
        ):
            publish_slot(stop, "2026-11-26T05:30")
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.args[0][-2:], ["--slot", "2026-11-26T05:30"])
        with patch("schedule.subprocess.run", return_value=SimpleNamespace(returncode=1)) as run:
            publish_slot(stop, "2026-11-26T05:30")
            run.assert_called_once()
        self.assertTrue(release.transient_network_error(IncompleteRead(b"partial")))
        with HTTPError("http://example", 404, "", {}, None) as missing:
            self.assertFalse(release.transient_network_error(missing))
        self.assertFalse(release.transient_network_error(release.ReviewRequired()))

    def test_due_slot_uses_the_last_shanghai_calendar_trigger(self):
        env = {"PUBLISH_TIMEZONE": "Asia/Shanghai", "PUBLISH_CHECK_TIMES": "05:30,08:30,11:30,14:30,17:30,20:30,23:30"}
        _, zone, slots = configuration.schedule_settings(env)
        for hour, minute, expected in ((21, 29, "2026-11-26T23:30"), (21, 30, "2026-11-27T05:30"),
                                       (6, 30, "2026-11-26T14:30")):
            now = datetime(2026, 11, 26, hour, minute, tzinfo=timezone.utc)
            self.assertEqual(due_slot(now, zone, slots).strftime(SLOT_FORMAT), expected)
        with self.assertRaisesRegex(ValueError, "PUBLISH_CHECK_TIMES"):
            configuration.schedule_settings(env | {"PUBLISH_CHECK_TIMES": "05:30,05:30"})
        self.assertFalse(configuration.schedule_settings(env | {"PUBLISH_SCHEDULE_ENABLED": "0"})[0])

    def test_changing_timezone_uses_the_same_marker_clock(self):
        _, zone, slots = configuration.schedule_settings({
            "PUBLISH_TIMEZONE": "America/New_York", "PUBLISH_CHECK_TIMES": "01:30,02:30",
        })
        early = due_slot(datetime(2026, 11, 1, 5, 31, tzinfo=timezone.utc), zone, slots)
        late = due_slot(datetime(2026, 11, 1, 6, 31, tzinfo=timezone.utc), zone, slots)
        self.assertEqual(early.astimezone(MARKER_ZONE).strftime(SLOT_FORMAT), "2026-11-01T13:30")
        self.assertEqual(early.astimezone(timezone.utc), late.astimezone(timezone.utc))
        spring = due_slot(datetime(2026, 3, 8, 8, 0, tzinfo=timezone.utc), zone, slots)
        self.assertEqual(spring.strftime(SLOT_FORMAT), "2026-03-08T01:30")


class RuleChangeTests(unittest.TestCase):
    def test_optional_apple_role_keeps_automation_and_review_boundaries(self):
        roles = ROLES | {"apple": "Apple"}
        automatic = {"roles": roles, "proxy": ["apple"], "proxy_removals": True,
                     "services": {"apple-tv": ["tv.example"]}}
        refs = {"apple": "Apple", "apple-tv": "Apple", "domestic-ip": "DIRECT"}
        configuration.validate_automation(automatic, refs)
        with self.assertRaisesRegex(ValueError, "both general proxy and service"):
            configuration.validate_automation(automatic | {"proxy": ["apple", "apple-tv"]}, refs)
        for bad in ("DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL",
                    ROLES["proxy"], ROLES["media"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                configuration.validate_automation(automatic | {"roles": ROLES | {"apple": bad}}, refs)
        old = bundle(apple=["DOMAIN,old.example"], **{"apple-tv": ["DOMAIN,keep.tv.example"]})
        old["rules"] = ["RULE-SET,apple,Apple", "RULE-SET,apple-tv,Apple", "MATCH,fallback"]
        new = deepcopy(old)
        new["rule-providers"]["apple"]["payload"] = ["DOMAIN,new.example"]
        new["rule-providers"]["apple-tv"]["payload"] += ["DOMAIN,new.tv.example", "DOMAIN,foreign.example"]
        statuses = {sample: row["status"] for row in rule_changes.compare(old, new, automatic=automatic)
                    for sample in row["samples"]}
        self.assertEqual(statuses, {"old.example": "allowed", "new.example": "allowed",
                                    "new.tv.example": "allowed", "foreign.example": "review"})
        moved = deepcopy(old)
        moved["rules"][0] = "RULE-SET,apple,Renamed"
        self.assertTrue(any(row["status"] != "allowed"
                            for row in rule_changes.compare(old, moved, automatic=automatic)))
        probes = {"baseline": {}, "converged": {}, "geo": {}, "guards": {
            "openai_suffixes": {"provider": "ai-example", "domains": ["ai.example"]},
            "domestic_anchors": {"provider": "local-example", "domains": ["local.example"]},
            "direct_ports": {"provider": "mixed-example"}}}
        refs = {"ai-example": "Apple", "local-example": "DIRECT", "mixed-example": "DIRECT"}
        with self.assertRaisesRegex(ValueError, "dedicated policy"):
            configuration.validate_probes(probes, set(refs.values()), refs,
                                          {"roles": roles, "proxy": [], "services": {}})

    def test_suffix_rule_does_not_cover_a_different_domain(self):
        prior = bundle(domestic=["DOMAIN-SUFFIX,example.org"])
        candidate = bundle(domestic=["DOMAIN,example.org"])
        result = rule_changes.compare(prior, candidate)
        self.assertEqual(result[0]["status"], "review")
        self.assertEqual(result[0]["samples"], ["home-rule-probe.example.org"])

    def test_exact_covered_by_same_suffix_is_equivalent(self):
        prior = bundle(domestic=["DOMAIN-SUFFIX,example.org", "DOMAIN,api.example.org"])
        candidate = bundle(domestic=["DOMAIN-SUFFIX,example.org"])
        self.assertEqual(rule_changes.compare(prior, candidate), [])

    def test_opted_in_ordinary_coverage_expansion(self):
        prior = bundle(domestic=["DOMAIN-SUFFIX,example.org"])
        candidate = bundle(domestic=["DOMAIN-SUFFIX,example.org", "DOMAIN,new.example.net"])
        result = rule_changes.compare(prior, candidate, ["domestic"])
        self.assertEqual(result[0]["status"], "allowed")

    def test_cidr_partial_deletion_keeps_uncovered_range_visible(self):
        prior = bundle(domestic=["IP-CIDR,192.0.2.0/24,no-resolve"])
        candidate = bundle(domestic=["IP-CIDR,192.0.2.0/25,no-resolve"])
        result = rule_changes.compare(prior, candidate)
        self.assertEqual(result[0]["samples"], ["192.0.2.128–192.0.2.255"])

    def test_removed_no_resolve_changes_domain_resolution(self):
        prior = bundle(domestic=["IP-CIDR6,2001:db8::/120,no-resolve"])
        candidate = bundle(domestic=["IP-CIDR6,2001:db8::/120"])
        result = rule_changes.compare(prior, candidate)
        self.assertEqual(result[0]["kind"], "ipv6-resolved")
        self.assertEqual(result[0]["status"], "review")

    def test_openai_subdomains_require_suffix_coverage(self):
        guards = {"openai_suffixes": {"provider": "ai", "domains": ["ai.example"]},
                  "domestic_anchors": {"provider": "local", "domains": ["local.example"]}}
        profile = bundle(ai=["DOMAIN-SUFFIX,ai.example"], local=["DOMAIN,local.example"])
        providers = profile["rule-providers"]
        verify_release.check_policy(providers, profile["rules"], guards)
        providers["ai"]["payload"][0] = "DOMAIN,ai.example"
        with self.assertRaisesRegex(ValueError, r"suffix coverage lost: ai\.example"):
            verify_release.check_policy(providers, profile["rules"], guards)

    def test_formal_gemini_guard_cannot_be_replaced_by_ordinary_scope(self):
        automatic = {"roles": ROLES}
        refs = {"ai": "ChatGPT", "gemini": "Gemini", "local": "DIRECT", "mixed": "DIRECT", "domestic-ip": "DIRECT"}
        targets = set(refs.values())
        probes = {
            "guards": {"openai_suffixes": {"provider": "ai", "domains": ["ai.example"]},
                       "gemini_suffixes": {"provider": "gemini", "domains": ["gemini.example"]},
                       "domestic_anchors": {"provider": "local", "domains": ["local.example"]},
                       "direct_ports": {"provider": "mixed"}},
            "baseline": {"ai.example": ["RuleSet(ai)", "ChatGPT"]},
            "converged": {"gemini.example": ["RuleSet(gemini)", "Gemini"]},
            "geo": {"rules": ["MATCH,TEST"],
                    "probes": {"site.example": ["GeoSite(example)", "TEST"],
                               "[2001:db8::1]": ["GeoIP(test)", "TEST"],
                               "[2001:db8::2]": ["IPASN(123)", "TEST"],
                               "otherwise.example": ["Match", "TEST"]}},
        }
        with patch.dict("os.environ", {"RULES_FORMAL_READBACK": "1"}):
            configuration.validate_probes(probes, targets, refs, automatic)
            missing = deepcopy(probes)
            del missing["guards"]["gemini_suffixes"]
            with self.assertRaisesRegex(ValueError, "required for the formal Gemini policy"):
                configuration.validate_probes(missing, targets, refs, automatic)
            forbidden = automatic | {"roles": automatic["roles"] | {"media": "Gemini"}}
            with self.assertRaisesRegex(ValueError, "cannot target built-in or strict AI groups"):
                configuration.validate_automation(forbidden, refs)
            default = automatic["roles"]["proxy"]
            for target in (default, "DIRECT", automatic["roles"]["media"], "ChatGPT"):
                migrated = refs | {"gemini": target}
                probes["converged"]["gemini.example"][-1] = target
                if target == default:
                    configuration.validate_probes(probes, set(migrated.values()), migrated, automatic)
                else:
                    with self.assertRaisesRegex(ValueError, "protected Gemini domains"):
                        configuration.validate_probes(probes, set(migrated.values()), migrated, automatic)
            profile = bundle(ai=["DOMAIN-SUFFIX,ai.example"], gemini=["DOMAIN,gemini.example"],
                             local=["DOMAIN,local.example"], mixed=["DOMAIN,mixed.example"])
            with self.assertRaisesRegex(ValueError, "Gemini domain suffix coverage lost"):
                verify_release.check_policy(profile["rule-providers"], profile["rules"], probes["guards"])

    def test_automatic_policy_matches_only_confirmed_directions(self):
        old = bundle(ordinary=["DOMAIN,keep.example", "DOMAIN,old.example"],
                     media=["DOMAIN,keep.media.example"], protected=["DOMAIN,important.example"])
        old["rules"] = ["RULE-SET,protected,AI", "RULE-SET,ordinary,Renamed proxy",
                        "RULE-SET,media,Renamed media", "MATCH,fallback"]
        new = bundle(ordinary=["DOMAIN,keep.example", "DOMAIN,new.example"],
                     media=["DOMAIN,keep.media.example", "DOMAIN,new.media.example", "DOMAIN,shared.example"],
                     protected=["DOMAIN,important.example"])
        new["rules"] = old["rules"]
        result = rule_changes.compare(old, new, automatic={
            "roles": ROLES | {"proxy": "Renamed proxy", "media": "Renamed media"},
            "proxy": ["ordinary"], "proxy_removals": True, "services": {"media": ["media.example"]},
        })
        self.assertEqual({item: row["status"] for row in result for item in row["samples"]}, {
            "old.example": "allowed", "new.example": "allowed", "new.media.example": "allowed",
            "shared.example": "review",
        })

    def test_domestic_ip_checks_entire_interval_and_defers_known_ranges(self):
        old = bundle(**{"domestic-ip": ["IP-CIDR,192.0.2.0/25,no-resolve"]})
        old["rules"] = ["RULE-SET,domestic-ip,DIRECT,no-resolve", "MATCH,fallback"]
        new = bundle(**{"domestic-ip": ["IP-CIDR,192.0.2.0/24,no-resolve", "IP-CIDR6,2001:db8::/126,no-resolve"]})
        new["rules"] = old["rules"]
        def lookup(address):
            cn = address.version == 4 or int(address) % 4 < 2
            return ({"country": {"iso_code": "CN" if cn else "US"}}, 25 if address.version == 4 else 127)
        country = SimpleNamespace(get_with_prefix_len=lookup)
        policy = {"domestic_ip": True, "roles": ROLES}
        result = rule_changes.compare(old, new, automatic=policy, country=country)
        self.assertEqual({r["kind"]: r["status"] for r in result}, {"ipv4": "allowed", "ipv6": "review"})
        result = rule_changes.compare(old, new, automatic=policy | {
            "deferred_direct": ["192.0.2.129–192.0.2.130"],
        }, country=country)
        self.assertTrue(all(r["status"] == "review" for r in result))

    def test_ordinary_domain_does_not_bypass_competing_ip_priority(self):
        old = bundle(ordinary=["DOMAIN,old.example"], direct=["IP-CIDR,192.0.2.0/24,no-resolve"])
        old["rules"] = ["RULE-SET,ordinary,🛡️ 默认代理", "RULE-SET,direct,DIRECT,no-resolve", "MATCH,fallback"]
        new = bundle(ordinary=["DOMAIN,old.example", "DOMAIN,new.example"],
                     direct=["IP-CIDR,192.0.2.0/24,no-resolve"])
        new["rules"] = old["rules"]
        result = rule_changes.compare(old, new, automatic={"roles": ROLES, "proxy": ["ordinary"]})
        self.assertEqual(result[0]["status"], "conditional")
        self.assertEqual(result[0]["samples"], ["new.example"])

    def test_same_as_fallback_ip_rule_is_still_an_explicit_competitor(self):
        old = bundle(ordinary=["DOMAIN,old.example"], direct=["IP-CIDR,192.0.2.0/24,no-resolve"])
        old["rules"] = ["RULE-SET,ordinary,🛡️ 默认代理", "RULE-SET,direct,DIRECT,no-resolve", "MATCH,DIRECT"]
        new = deepcopy(old)
        new["rule-providers"]["ordinary"]["payload"].append("DOMAIN,new.example")
        policy = {"roles": ROLES, "proxy": ["ordinary"]}
        self.assertEqual(rule_changes.compare(old, new, automatic=policy)[0]["status"], "conditional")
        old["rules"].pop(1)
        new["rules"].pop(1)
        self.assertEqual(rule_changes.compare(old, new, automatic=policy)[0]["status"], "allowed")


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        with_config = tempfile.TemporaryDirectory()
        self.addCleanup(with_config.cleanup)
        root = Path(with_config.name)
        patch_state = patch.multiple(release, STATE=root, RELEASES=root / "releases")
        patch_state.start()
        self.addCleanup(patch_state.stop)
        release.RELEASES.mkdir()
        self.rule = {"id": "ordinary", "name": "ordinary", "outputs": ["mihomo"], "sources": [
            {"url": "https://raw.githubusercontent.com/org/repo/" + "a" * 40 + "/ordinary.list"}
        ]}

    def test_point_ignores_stale_pid_link_and_cleans_only_its_own_failed_link(self):
        old, new = "20261229T000000000000Z", "20261230T000000000000Z"
        release.point("current", old)
        stale = release.STATE / f".current-{release.os.getpid()}"
        stale.symlink_to(Path("releases") / old)
        replace = Path.replace
        def fail(path, target):
            if path.name.startswith(".current-"):
                raise OSError("fixture_replace_failed")
            return replace(path, target)
        with patch.object(Path, "replace", fail):
            with self.assertRaisesRegex(OSError, "fixture_replace_failed"):
                release.point("current", new)
        self.assertEqual(release.current(), old)
        self.assertEqual(list(release.STATE.glob(".current-*")), [stale])
        release.point("current", new)
        self.assertEqual(release.current(), new)
        self.assertEqual(list(release.STATE.glob(".current-*")), [stale])
        release.point("previous", old)
        self.assertEqual((release.STATE / "previous").readlink(), Path("releases") / old)
        release.point("previous", "")
        self.assertFalse((release.STATE / "previous").is_symlink())

    def settings(self, policy=None, household=()):
        return configuration.Configuration(
            {"geo_sources": GEO, "automatic_updates": {"roles": ROLES}} | (policy or {}),
            list(household), {"guards": {}}, {"sources.yaml": "snapshot"},
        )

    def test_unapproved_prm_rule_changes_are_rejected(self):
        initial = {"clients": release.CLIENTS, "rules": [self.rule],
                   "update": {"schedule": {"mode": "manual"}}}
        release.checked_config(initial, [self.rule])
        with self.assertRaisesRegex(RuntimeError, "declared baseline"):
            release.checked_config(initial | {"rules": [self.rule | {"ops": [{"type": "exclude_kinds"}]}]}, [self.rule])
        release.write_json(release.STATE / "managed-config.json", initial)
        with self.assertRaisesRegex(RuntimeError, "configuration drift"):
            release.checked_config(initial | {"rules": [self.rule | {"ops": [{"type": "exclude_kinds"}]}]}, [self.rule])

    def test_reviewed_inputs_freeze_upstream_and_require_transitive_approval(self):
        policy = {"sources": {"origin": ["org/repo", "main"]}, "providers": {
            "b": ["origin", "b.list", "classical"], "c": ["origin", "c.list", "classical"],
            "a": {"sources": [{"ref": "b"}]}, "d": {"sources": [{"ref": "a"}]},
        }}
        old = {"origin": ["org/repo", "a" * 40]}
        new = {"origin": ["org/repo", "b" * 40]}
        previous = {rule["id"]: rule for rule in release.desired_rules(policy, old)}
        frozen = release.reviewed_inputs(policy, new, previous, [])
        self.assertEqual({rule["id"]: rule for rule in frozen}, previous)
        with self.assertRaisesRegex(release.ReviewRequired, "advance: a, d"):
            release.reviewed_inputs(policy, new, previous, ["b"])
        approved = {rule["id"]: rule for rule in release.reviewed_inputs(policy, new, previous, ["a", "b", "d"])}
        self.assertEqual(approved["c"], previous["c"])
        for change in (
            {"b": ["origin", "other.list", "classical"]},
            {"a": {"sources": [{"ref": "c"}]}},
        ):
            altered = policy | {"providers": policy["providers"] | change}
            with self.assertRaises(release.ReviewRequired):
                release.reviewed_inputs(altered, old, previous, [])
        with self.assertRaisesRegex(release.ReviewRequired, "rule_inputs"):
            release.provider_inputs({"sources": old}, policy)

    def test_patch_before_value_is_unknown_not_permission_to_resend(self):
        initial = {"clients": release.CLIENTS, "rules": [self.rule],
                   "update": {"schedule": {"mode": "manual"}}}
        marker = release.STATE / "pending-prm-config.json"
        release.write_json(marker, {"before": initial, "after": initial | {"rules": []}, "version": 1})
        with patch.object(release, "api", return_value={"config": initial, "version": 1}) as api:
            with self.assertRaisesRegex(RuntimeError, "do not resend"):
                release.update({}, {})
        api.assert_not_called()
        self.assertTrue(marker.exists())

    def test_post_intent_survives_hard_interrupt_and_blocks_replay(self):
        config = {"clients": release.CLIENTS, "rules": [self.rule],
                  "update": {"schedule": {"mode": "manual"}}}
        marker = release.STATE / "pending-prm-config.json"

        def api(path, body=None):
            if path == "updates/current":
                return None
            if path == "config":
                return {"config": config, "version": 1}
            if path == "updates":
                self.assertEqual(json.loads(marker.read_bytes())["stage"], "update")
                raise KeyboardInterrupt()
            self.fail(path)

        with patch.object(release, "api", side_effect=api):
            with self.assertRaises(KeyboardInterrupt):
                release.update({}, {}, {}, resolved=[self.rule])
        with patch.object(release, "api") as api:
            with self.assertRaisesRegex(RuntimeError, "requires reconcile"):
                release.update({}, {})
            api.assert_not_called()
        self.assertTrue(marker.exists())

    def test_completed_post_consumes_slot_before_intent_removal(self):
        config = {"clients": release.CLIENTS, "rules": [self.rule],
                  "update": {"schedule": {"mode": "manual"}}}
        slot = "2026-11-26T05:30"
        terminal = {"id": "original", "scope": "all", "status": "completed", "issues": [],
                    "rules_failed": 0, "rules_succeeded": 1}
        with (patch.object(release, "api", side_effect=lambda path, body=None: (
                {"id": "original"} if path == "updates" else None if path == "updates/current"
                else {"config": config, "version": 1})),
              patch.object(release, "wait_prm_update", return_value=terminal)):
            release.update({}, {"slot": slot, "slot_marker": slot}, {}, resolved=[self.rule])
        self.assertEqual((release.STATE / ".scheduled-slot").read_text().strip(), slot)
        self.assertEqual(json.loads((release.STATE / "last-check.json").read_bytes())["status"], "interrupted")
        self.assertFalse((release.STATE / "pending-prm-config.json").exists())

    def test_known_post_recovery_only_reads_the_original_job(self):
        config = {"version": 1, "config": {"rules": [self.rule]}}
        marker = release.STATE / "pending-prm-config.json"
        slot = "2026-11-26T05:30"
        release.write_json(marker, {"stage": "update", "job": "original", "config": config,
                                   "sources": {}, "desired": [self.rule],
                                   "operation": {"slot": slot, "slot_marker": slot}})
        terminal = {"id": "original", "scope": "all", "status": "completed", "issues": [],
                    "rules_failed": 0, "rules_succeeded": 1}
        with (patch.object(release, "api", return_value=config) as api,
              patch.object(release, "wait_prm_update", return_value=terminal) as wait):
            release.reconcile_prm({})
        api.assert_called_once_with("config")
        wait.assert_called_once_with("original")
        self.assertFalse(marker.exists())
        self.assertEqual((release.STATE / ".scheduled-slot").read_text().strip(), slot)
        self.assertEqual(json.loads((release.STATE / "last-check.json").read_bytes())["status"], "interrupted")
        self.assertFalse((release.STATE / "last-success.json").exists())

    def test_terminal_failure_is_recorded_and_ends_its_slot_without_adopting_output(self):
        marker = release.STATE / "pending-prm-config.json"
        config = {"version": 1, "config": {"rules": [self.rule]}}
        slot = "2026-11-26T05:30"
        release.write_json(marker, {"stage": "update", "job": "original", "config": config,
                                   "desired": [self.rule], "operation": {"slot": slot, "slot_marker": slot}})
        terminal = {"id": "original", "scope": "all", "status": "failed",
                    "issues": [{"subject": "geo", "stage": "geo", "message": "failed"}]}
        with (patch.object(release, "api", return_value=config),
              patch.object(release, "wait_prm_update", return_value=terminal),
              self.assertRaisesRegex(RuntimeError, "original.*failed")):
            release.reconcile_prm({})
        self.assertFalse(marker.exists())
        self.assertEqual((release.STATE / ".scheduled-slot").read_text().strip(), slot)
        report = json.loads((release.STATE / "last-check.json").read_bytes())
        self.assertEqual(report["status"], "failed")
        self.assertFalse((release.STATE / "last-success.json").exists())
        self.assertEqual(release.current(), "")

    def test_unknown_intent_blocks_memoization_and_config_adoption_before_native_reads(self):
        marker = release.STATE / "pending-prm-config.json"
        marker.write_text('{"stage":"update"}')
        for action in ("publish", "stage", "adopt-config", "promote", "rollback"):
            with patch.object(release, "api") as api, patch.object(release, "stage") as stage:
                with self.assertRaisesRegex(RuntimeError, "pending PRM write"):
                    release.run(action, None, self.settings(), {"slot": "2026-11-26T05:30"})
            api.assert_not_called()
            stage.assert_not_called()
        self.assertTrue(marker.exists())

    def test_removed_upstream_provider_can_be_explicitly_reviewed(self):
        previous = {"a": {"id": "a", "sources": [{"ref": "b"}]},
                    "b": {"id": "b", "sources": [{"url": "https://source.test/b"}]},
                    "c": {"id": "c", "name": "c", "outputs": ["mihomo"], "sources": [{"content": "kept"}]}}
        policy = {"sources": {}, "providers": {"a": {"sources": [{"ref": "c"}]},
                                              "c": {"sources": [{"content": "kept"}]}}}
        result = release.reviewed_inputs(policy, {}, previous, ["a", "b"])
        self.assertEqual({row["id"] for row in result}, {"a", "c"})
        with self.assertRaisesRegex(release.ReviewRequired, "completely describe"):
            release.provider_inputs({"rule_inputs": {"a": previous["a"]}}, policy, providers={"a", "b", "c"})

    def test_advance_without_explicit_pin_cannot_promote_a_retained_provider(self):
        old = "20261126T000001000000Z"
        public = self.setup_release(old, "")
        expected = {"rule-providers": {"ordinary": release.read_provider(b"payload: ['DOMAIN,example.test']")},
                    "rules": ["RULE-SET,ordinary,PROXY", "MATCH,DIRECT"]}
        (public.parent / "rules.yaml").write_text(release.yaml.safe_dump(expected))
        self.seal_release(public, rule_inputs={"ordinary": self.rule},
                          sources={"origin": ["org/repo", "b" * 40]})
        release.point("current", old)
        settings = self.settings({"providers": {"ordinary": ["origin", "ordinary.list", "classical"]},
                                  "sources": {"origin": ["org/repo", "main"]},
                                  "early_rules": [], "rules": expected["rules"]})
        with patch.object(release, "update") as update:
            with self.assertRaisesRegex(release.ReviewRequired, "explicit reviewed sources"):
                release.stage(settings, {}, {"base": old, "bundle": expected, "advance": ["ordinary"]})
        update.assert_not_called()

    def test_corrupt_activated_candidate_recovers_only_verified_fallback(self):
        old, candidate = "20261126T000001000000Z", "20261126T000002000000Z"
        previous = self.setup_release(old, "")
        staged = self.setup_release(candidate, old)
        (staged / "GeoIP.dat").write_bytes(b"corrupt")
        pending = release.STATE / "pending.json"
        release.write_json(pending, {"old": old, "version": candidate})
        release.point("current", candidate)
        with patch.object(release, "check_public") as readback:
            with self.assertRaisesRegex(RuntimeError, "original verified"):
                release.recover()
        self.assertEqual(release.current(), old)
        readback.assert_called_once_with(previous)
        self.assertTrue(staged.parent.exists())
        self.assertFalse(pending.exists())
        release.point("current", candidate)
        release.write_json(pending, {"old": old, "version": candidate})
        (previous / "GeoIP.dat").write_bytes(b"also corrupt")
        with self.assertRaises(RuntimeError):
            release.recover()
        self.assertEqual(release.current(), candidate)
        self.assertTrue(pending.exists())

    def test_first_reviewed_install_does_not_require_previous_inputs(self):
        policy = {"providers": {"ordinary": ["origin", "ordinary.list", "classical"]},
                  "sources": {"origin": ["org/repo", "main"]}, "early_rules": [],
                  "rules": ["RULE-SET,ordinary,PROXY", "MATCH,DIRECT"],
                  "geo_sources": GEO | {"GeoSite.dat": GEO["GeoSite.dat"] | {"license": "CC BY 4.0"}}}
        expected = {"rule-providers": {"ordinary": release.read_provider(b"payload: ['DOMAIN,example.test']")},
                    "rules": policy["rules"]}
        pins = {"origin": ["org/repo", "a" * 40]}
        config = {"version": 1, "config": {"rules": [self.rule]}}

        def geo(definitions, target, *args):
            for name in release.GEO_FILES:
                (target / name).write_bytes(b"fixture")
            return {name: release.geo_record(definition, "a" * 40 if name.endswith(".dat") else "2026-11")
                    for name, definition in definitions.items()}

        with (patch.object(release, "update", return_value=(pins, config, "job")),
              patch.object(release, "api", side_effect=lambda endpoint: {
                  "config": config, "updates/current": None, "updates?limit=1": {"items": [{"id": "job"}]}}[endpoint]),
              patch.object(release, "request", return_value=b"payload: ['DOMAIN,example.test']"),
              patch.object(release, "collect_geo", side_effect=geo),
              patch.object(verify_release, "check_core")):
            version = release.stage(self.settings(policy), {}, {"base": "", "sources": pins, "bundle": expected})
        metadata = release.verified_assets(release.RELEASES / version)
        self.assertEqual(metadata["rule_inputs"], {"ordinary": self.rule})

    def test_reconcile_without_pending_checks_current_and_records_actual_readback(self):
        version = "20261126T000001000000Z"
        public = self.setup_release(version, "")
        release.point("current", version)
        with (patch("sys.argv", ["prm_release", "reconcile"]),
              patch.object(release, "check_public") as check):
            release.main()
        check.assert_called_once_with(public)
        report = json.loads((release.STATE / "last-check.json").read_bytes())
        self.assertEqual((report["status"], report["public_readback_batch"]), ("unchanged", version))

    def test_missing_or_corrupt_old_assets_block_reuse_and_recovery(self):
        old, candidate = "20261126T000001000000Z", "20261126T000002000000Z"
        public = self.setup_release(old, "")
        self.setup_release(candidate, old)
        release.point("current", old)
        path = public.parent / "manifest.json"
        metadata = json.loads(path.read_bytes())
        for broken in (metadata | {"assets": {}}, metadata):
            release.write_json(path, broken)
            (public / "GeoIP.dat").write_bytes(b"corrupt")
            with patch.object(release, "check_public") as check:
                with self.assertRaisesRegex(RuntimeError, "original verified"):
                    release.publish(candidate, {})
            check.assert_not_called()
            self.assertEqual(release.current(), old)

    def test_same_byte_rule_input_change_is_adopted(self):
        old, candidate = "20261126T000001000000Z", "20261126T000002000000Z"
        previous = self.setup_release(old, "")
        staged = self.setup_release(candidate, old)
        self.seal_release(previous, rule_inputs={"ordinary": self.rule})
        self.seal_release(staged, rule_inputs={"ordinary": self.rule | {"sources": [{"content": "DOMAIN,example.test"}]}})
        release.point("current", old)
        with patch.object(release, "check_public"):
            self.assertEqual(release.publish(candidate, {}), "published")
        self.assertEqual(release.current(), candidate)

    def test_prm_consumes_late_partial_result_from_the_original_job(self):
        now = 0
        config = {"clients": release.CLIENTS, "rules": [self.rule],
                  "update": {"schedule": {"mode": "manual"}}}
        report = {}

        def advance(seconds):
            nonlocal now
            now += seconds

        def api(path, body=None, timeout=45):
            if path == "config":
                return {"config": config, "version": 1}
            if path == "updates":
                self.assertEqual(report["prm_update_status"], "unconfirmed")
                return {"id": "original"}
            if path == "updates/current":
                if "prm_job" not in report or now >= 422:
                    return None
                self.assertLessEqual(timeout, 5)
                if now == 2:
                    raise ConnectionError("one lost read")
                return {"id": "original"}
            self.assertEqual((path, now), ("updates/original", 422))
            return {"id": "original", "finished_at": "2026-12-21T00:37:20Z", "scope": "all",
                    "status": "completed_with_errors", "rules_succeeded": 0, "rules_failed": 1,
                    "issues": [{"stage": "rule", "subject": "ordinary", "message": "source stalled"}]}

        with (
            patch.object(release, "api", side_effect=api) as calls,
            patch.object(release, "monotonic", side_effect=lambda: now),
            patch.object(release, "sleep", side_effect=advance),
        ):
            _, _, job = release.update({}, report, {}, resolved=[self.rule])
        self.assertEqual(job, "original")
        self.assertEqual(sum(call.args[0] == "updates" for call in calls.call_args_list), 1)
        self.assertEqual(report["prm_update_status"], "completed_with_errors")
        self.assertEqual(report["rule_failures"], {"ordinary": ["source stalled"]})

    def test_prm_deadline_and_different_job_do_not_supply_artifacts(self):
        for seen, ended, message in (
            ("original", 480, "no confirmed result"),
            ("another", 0, "displaced"),
        ):
            with self.subTest(seen=seen):
                now = 0

                def advance(seconds):
                    nonlocal now
                    now += seconds

                with (
                    patch.object(release, "api", return_value={"id": seen}) as api,
                    patch.object(release, "monotonic", side_effect=lambda: now),
                    patch.object(release, "sleep", side_effect=advance),
                    self.assertRaisesRegex(RuntimeError, message),
                ):
                    release.wait_prm_update("original")
                self.assertEqual(now, ended)
                self.assertEqual({call.args[0] for call in api.call_args_list}, {"updates/current"})

    def test_unknown_prm_start_does_not_authorize_scheduled_replay(self):
        def lost_response(*args):
            args[3]["prm_update_status"] = "unconfirmed"
            raise ConnectionError("update acknowledgement lost")

        with (
            patch("sys.argv", ["prm_release", "publish"]),
            patch.object(release.configuration, "load", return_value=self.settings()),
            patch.object(release, "check_configuration_version"),
            patch.object(release, "check_readback_origin"),
            patch.object(release, "current", return_value="active"),
            patch.object(release, "run", side_effect=lost_response),
            self.assertRaises(ConnectionError),
        ):
            release.main()
        receipt = json.loads((release.STATE / "last-check.json").read_bytes())
        self.assertEqual((receipt["status"], receipt["prm_update_status"]), ("failed", "unconfirmed"))
        self.assertNotIn("retryable", receipt)

    def test_read_failure_after_completed_job_cannot_retry_the_whole_publish(self):
        def read_failed(*args):
            args[3].update(prm_update_status="completed", prm_job="already-sent")
            raise ConnectionError("later read failed")

        with (patch("sys.argv", ["prm_release", "publish"]),
              patch.object(release.configuration, "load", return_value=self.settings()),
              patch.object(release, "check_configuration_version"), patch.object(release, "check_readback_origin"),
              patch.object(release, "current", return_value="active"),
              patch.object(release, "run", side_effect=read_failed), self.assertRaises(ConnectionError)):
            release.main()
        report = json.loads((release.STATE / "last-check.json").read_bytes())
        self.assertNotIn("retryable", report)
        self.assertEqual(report["prm_job"], "already-sent")

    def test_reviewed_stage_cannot_hide_extra_rules_or_switch_the_live_batch(self):
        import yaml

        old = "20261126T000001000000Z"
        source = ["org/repo", "a" * 40]
        policy = {"providers": {"ordinary": ["origin", "ordinary.list", "classical"]},
                  "sources": {"origin": ["org/repo", "main"]},
                  "early_rules": [], "rules": ["RULE-SET,ordinary,PROXY", "MATCH,DIRECT"]}
        public = self.setup_release(old, "")
        manifest = {"version": old, "base": "", "files": sorted(p.name for p in public.iterdir()),
                    "sources": {"origin": source}, "geo": geo_metadata()}
        release.write_json(public.parent / "manifest.json", manifest)
        release.point("current", old)
        (release.STATE / "household-rules.yaml").write_text('["DOMAIN,local,DIRECT"]')
        before = {"rule-providers": {"ordinary": {"type": "inline", "behavior": "classical",
                                                 "payload": ["DOMAIN,old.example"]}},
                  "rules": ["DOMAIN,local,DIRECT", *policy["rules"]]}
        (public.parent / "rules.yaml").write_text(yaml.safe_dump(before))
        self.seal_release(public, rule_inputs={"ordinary": self.rule})
        expected = before | {"rule-providers": {"ordinary": before["rule-providers"]["ordinary"] |
                                               {"payload": ["DOMAIN,new.example"]}}}
        reviewed = {"base": old, "bundle": expected}
        config = {"version": 7, "config": {"rules": [self.rule]}}
        settings = self.settings(policy, before["rules"][:1])
        with (
            patch.multiple(release, POLICY_DIR=release.STATE),
            patch.object(release, "update", return_value=({"origin": source}, config, 12)) as update,
            patch.object(release, "api", side_effect=lambda endpoint: {
                "updates/current": None, "updates?limit=1": {"items": [{"id": 12}]}, "config": config,
            }[endpoint]),
            patch.object(release, "request", return_value=b"payload: ['DOMAIN,new.example','DOMAIN,extra.example']") as fetch,
            patch.object(verify_release, "check_core"),
        ):
            with self.assertRaisesRegex(release.ReviewRequired, "different current batch"):
                release.stage(settings, {}, reviewed | {"base": ""})
            update.assert_not_called()
            with self.assertRaisesRegex(release.ReviewRequired, "complete reviewed bundle"):
                release.stage(settings, {}, reviewed)
            self.assertEqual(list(release.RELEASES.iterdir()), [public.parent])
            fetch.return_value = b"payload: ['DOMAIN,new.example']"
            info = {}
            staged = release.stage(settings, info, reviewed)
            update.assert_called_with(settings.policy, info, {"origin": source}, resolved=[self.rule])
            self.assertEqual(release.current(), old)
            self.assertEqual((release.RELEASES / staged / "public/GeoIP.dat").read_bytes(),
                             (public / "GeoIP.dat").read_bytes())

    def test_first_stage_requires_reviewed_coverage_and_automatic_publish_cannot_use_it(self):
        with patch.object(release, "update") as update:
            with self.assertRaisesRegex(release.ReviewRequired, "independent reviewed bundle"):
                release.stage(self.settings(), {})
            with self.assertRaisesRegex(ValueError, "explicit promotion"):
                release.run("publish", None, {}, {}, {"base": "", "bundle": {}})
            reviewed = {"base": "", "bundle": {}, "sources": {"origin": ["owner/source", "a" * 40]}}
            settings = self.settings({"sources": {"origin": ["owner/source", "main"]}})
            with self.assertRaisesRegex(release.ReviewRequired, "verified redistribution license"):
                release.stage(settings, {}, reviewed)
            update.assert_not_called()

    def test_scheduled_same_input_checks_public_once_per_day(self):
        old = "20261126T000001000000Z"
        public = self.setup_release(old, "")
        release.point("current", old)
        snapshot = {"sources": {}, "geo": {}, "local_config": {}}
        release.write_json(release.STATE / "last-scheduled.json", {
            "status": "published", "current_release": old, "input_snapshot": snapshot,
            "public_check_day": "2026-11-25", "retained_providers": {"one": []},
        })
        report = {"slot": "2026-11-26T05:30"}
        with (
            patch.object(release, "automatic_inputs", return_value=snapshot),
            patch.object(release, "check_public") as check,
            patch.object(release, "stage") as stage,
        ):
            self.assertEqual(release.run("publish", None, self.settings(), report), "unchanged")
            check.assert_called_once_with(public)
            stage.assert_not_called()
            self.assertEqual(report["public_readback_batch"], old)
            self.assertTrue(report["skipped_build"])
            self.assertEqual(report["retained_providers"], {"one": []})

    def test_same_day_memoized_check_still_verifies_current_public_readback(self):
        current = "20261126T000001000000Z"
        self.setup_release(current, "")
        release.point("current", current)
        snapshot = {"sources": {}, "geo": {}, "local_config": {}}
        release.write_json(release.STATE / "last-scheduled.json", {
            "status": "unchanged", "current_release": current, "input_snapshot": snapshot,
            "public_check_day": "2026-11-26", "public_readback_batch": current,
        })
        report = {"slot": "2026-11-26T08:30"}
        with (patch.object(release, "automatic_inputs", return_value=snapshot),
              patch.object(release, "check_public") as check):
            self.assertEqual(release.run("publish", None, self.settings(), report), "unchanged")
        check.assert_called_once()
        self.assertEqual(report["public_readback_batch"], current)

    def test_pending_source_review_still_checks_current_public_batch(self):
        old = "20261126T000001000000Z"
        public = self.setup_release(old, "")
        release.point("current", old)
        report = {"slot": "2026-11-26T05:30"}
        with (patch.object(release, "automatic_inputs", side_effect=release.ReviewRequired("different source")),
              patch.object(release, "check_public") as check, patch.object(release, "stage") as stage,
              self.assertRaises(release.ReviewRequired)):
            release.run("publish", None, self.settings(), report)
        check.assert_called_once_with(public)
        stage.assert_not_called()
        self.assertEqual(report["public_check_day"], "2026-11-26")

    def test_formal_readback_does_not_use_internal_default(self):
        with (patch.dict("os.environ", {"RULES_FORMAL_READBACK": "1"}),
              patch.object(release, "ORIGIN", "http://origin:8081/active"),
              patch.object(release, "request") as fetch,
              self.assertRaisesRegex(ValueError, "requires an explicit HTTPS origin")):
            release.check_public(release.STATE)
        fetch.assert_not_called()

    def test_formal_geo_readback_checks_attribution_in_the_same_response(self):
        public = self.setup_release("20261126T000001000000Z", "")
        geo = geo_metadata()

        def fetch(url, *, formal):
            self.assertTrue(formal)
            name = url.rsplit("/", 1)[1]
            headers = Message()
            if name in geo:
                record = geo[name]
                source = ({
                    "Country.mmdb": "https://db-ip.com/db/download/ip-to-country-lite",
                    "ASN.mmdb": "https://db-ip.com/db/download/ip-to-asn-lite",
                }.get(name) or "https://github.com/" + record["source"])
                headers["Link"] = f'<{source}>; rel="via"'
                if name != "Country.mmdb" or valid:
                    headers["X-Geo-Attribution"] = "Fixture source attribution (https://db-ip.com)"
                if name != "GeoSite.dat":
                    license_path = "by-sa" if name == "GeoIP.dat" else "by"
                    headers["Link"] = f'<https://creativecommons.org/licenses/{license_path}/4.0/>; rel="license"'
            file = "rules/mihomo/" + name if name.endswith(".yaml") else name
            return (public / file).read_bytes(), headers

        with (patch.dict("os.environ", {"RULES_FORMAL_READBACK": "1"}),
              patch.object(release, "ORIGIN", "https://geo.example"),
              patch.object(release, "request", side_effect=fetch)):
            valid = True
            release.check_public(public)
            valid = False
            with self.assertRaisesRegex(ValueError, "attribution differs.*Country.mmdb"):
                release.check_public(public)

    def test_formal_rule_targets_allow_plain_groups_and_builtins_only(self):
        configuration.validate_publication_targets({"ChatGPT", "默认代理", "Apple", "REJECT-DROP"})
        for invalid in ("🤖 ChatGPT", "代理·下载", "Claude"):
            with self.subTest(target=invalid), self.assertRaisesRegex(ValueError, "plain policy group name"):
                configuration.validate_publication_targets({invalid})

    def test_partial_candidate_freezes_only_affected_provider(self):
        import yaml

        old = "20261126T000001000000Z"
        public = self.setup_release(old, "")
        release.point("current", old)
        rules = ["RULE-SET,ordinary,🛡️ 默认代理", "RULE-SET,closed,DIRECT",
                 "RULE-SET,lower,🎬 媒体", "RULE-SET,ai,ChatGPT", "MATCH,fallback"]
        before = {"rule-providers": {
            "ordinary": release.read_provider(b"payload: ['DOMAIN,ordinary.example']"),
            "closed": release.read_provider(b"payload: ['DOMAIN,closed.example']"),
            "lower": release.read_provider(b"payload: ['DOMAIN,lower.example']"),
            "ai": release.read_provider(b"payload: ['DOMAIN-SUFFIX,ai.example']"),
        }, "rules": rules}
        rule_files = public / "rules/mihomo"
        rule_files.mkdir(parents=True)
        for name, item in before["rule-providers"].items():
            (rule_files / f"{name}.yaml").write_text(yaml.safe_dump({"payload": item["payload"]}))
        (public.parent / "rules.yaml").write_text(yaml.safe_dump(before))
        prior = {"origin": ["org/repo", "a" * 40]}
        new = {"origin": ["org/repo", "b" * 40]}
        policy = {"providers": {name: ["origin", f"{name}.list", "classical"] for name in before["rule-providers"]},
                  "sources": {"origin": ["org/repo", "main"]}, "early_rules": [], "rules": rules[1:],
                  "automatic_updates": {"roles": ROLES, "proxy": ["ordinary"]}}
        release.write_json(public.parent / "manifest.json", {"version": public.parent.name, "sources": prior, "geo": geo_metadata(),
            "rule_inputs": {item["id"]: item for item in release.desired_rules(policy, prior)}})
        self.seal_release(public)
        (release.STATE / "household-rules.yaml").write_text(yaml.safe_dump(rules[:1]))
        config = {"config": {"rules": release.desired_rules(policy, new)}}
        def fetch(url):
            if "ordinary.yaml" in url:
                return b"payload: ['DOMAIN,ordinary.example','DOMAIN,added.example']"
            if "closed.yaml" in url:
                return b"payload: ['DOMAIN,closed.example','DOMAIN,unknown.example']"
            if "ai.yaml" in url:
                return b"payload: ['DOMAIN,ai.example']"
            return b"payload: ['DOMAIN,lower.example','DOMAIN,unknown.example']"
        def geo(definitions, target, *args):
            for file in public.glob("*.dat"):
                shutil.copyfile(file, target / file.name)
            return {}
        with (
            patch.multiple(release, POLICY_DIR=release.STATE),
            patch.object(release, "update", return_value=(new, config, 12)),
            patch.object(release, "api", side_effect=lambda endpoint: {
                "updates/current": None, "updates?limit=1": {"items": [{"id": 12}]}, "config": config}[endpoint]),
            patch.object(release, "request", side_effect=fetch),
            patch.object(release, "collect_geo", side_effect=geo),
            patch.object(verify_release, "check_core"),
        ):
            report = {}
            settings = self.settings(policy, rules[:1])
            settings.probes["guards"] = {
                "openai_suffixes": {"provider": "ai", "domains": ["ai.example"]},
                "domestic_anchors": {"provider": "closed", "domains": ["closed.example"]},
                "direct_ports": {"provider": "lower"},
            }
            new_id = release.stage(settings, report)
        result = release.RELEASES / new_id
        self.assertEqual(set(report["retained_providers"]), {"closed", "lower", "ai"})
        self.assertEqual(set(report["protection_failures"]), {"ai"})
        self.assertEqual({change["candidate_provider"] for change in report["reviewed_out"]}, {"closed", "lower"})
        self.assertEqual((result / "public/rules/mihomo/closed.yaml").read_bytes(),
                         (rule_files / "closed.yaml").read_bytes())
        manifest = json.loads((result / "manifest.json").read_bytes())
        self.assertIn("a" * 40, manifest["rule_inputs"]["closed"]["sources"][0]["url"])
        self.assertIn("a" * 40, manifest["rule_inputs"]["lower"]["sources"][0]["url"])
        self.assertIn("b" * 40, manifest["rule_inputs"]["ordinary"]["sources"][0]["url"])

    def test_retained_provider_pins_both_directions_of_its_reference_graph(self):
        def inputs(version):
            return {name: {"id": name, "sources": sources} for name, sources in (
                ("a", [{"ref": "b"}]),
                ("b", [{"url": f"https://raw.githubusercontent.com/owner/repo/{version}/b"}]),
                ("c", [{"url": f"https://raw.githubusercontent.com/owner/repo/{version}/c"}]),
                ("d", [{"ref": "a"}]),
            )}

        previous, candidate = inputs("a" * 40), inputs("b" * 40)
        held = {"a", "b", "d"}
        self.assertEqual(release.dependent_providers({"a"}, candidate), held)
        self.assertEqual(release.dependent_providers({"b"}, candidate), held)
        reviewed = release.fixed_provider_versions(list(candidate.values()),
                                                  {name: previous[name] for name in held})
        self.assertEqual({rule["id"]: rule for rule in reviewed}, previous | {"c": candidate["c"]})

    def test_native_config_operations_cover_add_remove_and_reorder(self):
        wanted = [self.rule | {"id": "new"}, self.rule]
        operations = release.rule_updates([self.rule, self.rule | {"id": "retired"}], wanted)
        self.assertEqual([operation["op"] for operation in operations], ["remove_rule", "add_rule", "reorder_rules"])

    def test_rollback_accepts_proven_legacy_sources_and_rejects_unverified_sources(self):
        geo = {name: {key: value for key, value in record.items() if key != "definition"}
               for name, record in geo_metadata().items()}
        self.assertTrue(release.eligible_geo({"geo": geo}))
        geo["GeoIP.dat"]["source"] = "Loyalsoldier/geoip"
        self.assertFalse(release.eligible_geo({"geo": geo}))

    def test_source_change_requires_stage_before_any_upstream_read(self):
        changed = GEO | {"GeoIP.dat": GEO["GeoIP.dat"] | {"branch": "another"}}
        metadata = {"geo": geo_metadata()}
        report = {}
        with patch.object(release, "revision") as revision:
            with self.assertRaisesRegex(release.ReviewRequired, "stage and promote"):
                release.automatic_inputs(self.settings({"geo_sources": changed}), report, metadata)
            revision.assert_not_called()
        self.assertEqual(report["geo_source_changes"], ["GeoIP.dat"])

    def test_same_source_fallback_is_never_used_for_a_new_branch(self):
        prior = self.setup_release("20261126T000001000000Z", "")
        metadata = geo_metadata()
        target = release.STATE / "output"
        target.mkdir()
        wanted = {name: item["version"] for name, item in metadata.items()} | {"GeoIP.dat": "b" * 40}
        with patch.object(release, "fetch_geo", side_effect=OSError("source unavailable")) as fetch:
            failures = {}
            output = release.collect_geo(GEO, target, prior, metadata, wanted, failures)
            self.assertEqual(output["GeoIP.dat"]["version"], "a" * 40)
            self.assertEqual((target / "GeoIP.dat").read_bytes(), (prior / "GeoIP.dat").read_bytes())
            self.assertEqual(set(failures), {"GeoIP.dat"})
            alternative = GEO | {"GeoIP.dat": GEO["GeoIP.dat"] | {"branch": "another"}}
            with self.assertRaisesRegex(OSError, "source unavailable"):
                release.collect_geo(alternative, target, prior, metadata, wanted)
            self.assertEqual(fetch.call_count, 2)

    def test_equal_geo_bytes_with_new_source_still_update_current_manifest(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        self.setup_release(old, "")
        current = self.setup_release(candidate, old)
        manifest = current.parent / "manifest.json"
        data = json.loads(manifest.read_bytes())
        new_geo = GEO["GeoIP.dat"] | {"branch": "second"}
        data["geo"]["GeoIP.dat"] = release.geo_record(new_geo, "a" * 40)
        release.write_json(manifest, data)
        release.point("current", old)
        with patch.object(release, "check_public") as check:
            self.assertEqual(release.publish(candidate, {}), "published")
            check.assert_called_once_with(current)
            self.assertEqual(release.current(), candidate)
            self.assertEqual(release.run("rollback", old, self.settings(), {}), "rolled-back")
            self.assertEqual(release.current(), old)

    def test_manual_promotion_rejects_stale_config_and_base(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        self.setup_release(old, "")
        staged = self.setup_release(candidate, "")
        release.point("current", old)
        path = staged.parent / "manifest.json"
        with self.assertRaisesRegex(RuntimeError, "Candidate configuration differs"):
            release.run("promote", candidate, self.settings(), {})
        manifest = json.loads(path.read_bytes()) | {"local_config": self.settings().versions}
        release.write_json(path, manifest)
        with patch.object(release, "local_config_versions", return_value={"sources.yaml": "changed"}):
            with self.assertRaisesRegex(RuntimeError, "Local rule inputs changed"):
                release.run("promote", candidate, self.settings(), {})
        with patch.object(release, "local_config_versions", return_value=self.settings().versions):
            with self.assertRaisesRegex(RuntimeError, "different current batch"):
                release.run("promote", candidate, self.settings(), {})
        self.assertEqual(release.current(), old)

    def test_promotion_rejects_asset_changed_after_stage(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        self.setup_release(old, "")
        staged = self.setup_release(candidate, old)
        release.point("current", old)
        manifest = staged.parent / "manifest.json"
        metadata = json.loads(manifest.read_bytes())
        release.write_json(manifest, metadata | {"assets": release.release_assets(staged.parent, metadata["files"])})
        (staged / "GeoIP.dat").write_bytes(b"unexpected staged edit")
        with (patch.object(release, "check_public") as check,
              self.assertRaisesRegex(RuntimeError, "assets differ")):
            release.publish(candidate, {})
        check.assert_not_called()
        self.assertEqual(release.current(), old)

    def setup_release(self, version, base):
        folder = release.RELEASES / version
        public = folder / "public"
        public.mkdir(parents=True)
        files = ["GeoSite.dat", "GeoIP.dat", "Country.mmdb", "ASN.mmdb"]
        for path in files:
            (public / path).write_text(path)
        (folder / "rules.yaml").write_text(release.yaml.safe_dump(bundle(ordinary=["DOMAIN,example.test"])))
        release.write_json(folder / "manifest.json", {
            "version": version, "base": base, "files": files, "geo": geo_metadata(),
            "rule_inputs": {"ordinary": self.rule},
        })
        self.seal_release(public)
        return public

    def seal_release(self, public, **extra):
        metadata = json.loads((public.parent / "manifest.json").read_bytes()) | extra
        metadata["files"] = sorted(str(path.relative_to(public)) for path in public.rglob("*") if path.is_file())
        metadata["assets"] = release.release_assets(public.parent, metadata["files"])
        release.write_json(public.parent / "manifest.json", metadata)

    def test_unchanged_release_checks_actual_public_files(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        public = self.setup_release(old, "")
        self.setup_release(candidate, old)
        release.point("current", old)
        with patch.object(release, "check_public", side_effect=RuntimeError("missing public file")) as check:
            with self.assertRaisesRegex(RuntimeError, "missing public file"):
                release.publish(candidate, {})
            check.assert_called_once_with(public)
        self.assertEqual(release.current(), old)

    def test_first_failure_deactivates_unverified_candidate(self):
        candidate = "20261126T000002000000Z"
        self.setup_release(candidate, "")
        release.write_json(release.STATE / "pending.json", {"old": "", "version": candidate})
        release.point("current", candidate)
        with patch.object(release, "check_public", side_effect=RuntimeError("public readback failed")):
            with self.assertRaisesRegex(RuntimeError, "public readback failed"):
                release.recover()
        self.assertEqual(release.current(), "")
        self.assertFalse((release.STATE / "pending.json").exists())

    def test_recovers_nas_activation_after_interrupted_readback(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        self.setup_release(old, "")
        public = self.setup_release(candidate, old)
        release.point("current", candidate)
        pending = release.STATE / "pending.json"
        release.write_json(pending, {"old": old, "version": candidate})
        with patch.object(release, "check_public") as check:
            release.recover()
            check.assert_called_once_with(public)
        self.assertEqual(release.current(), candidate)
        self.assertEqual((release.STATE / "previous").readlink().name, old)
        self.assertFalse(pending.exists())

    def test_reconcile_keeps_receipt_and_slot_across_interrupted_settlement(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        self.setup_release(old, "")
        public = self.setup_release(candidate, old)
        release.point("current", candidate)
        pending = release.STATE / "pending.json"
        slot = "2026-11-26T08:00"
        report = {"action": "publish", "slot": slot, "slot_marker": slot, "initial_release": old}
        release.write_json(pending, {"old": old, "version": candidate, "report": report})
        advance = release.advance_slot
        with (
            patch.object(release, "check_public") as check,
            patch.object(release, "advance_slot", side_effect=OSError("interrupted before marker")),
        ):
            with self.assertRaisesRegex(OSError, "interrupted"):
                release.recover()
            check.assert_called_once_with(public)
        self.assertTrue(pending.exists())
        with patch.object(release, "check_public") as check:
            release.recover()
            check.assert_called_once_with(public)
            check.reset_mock()
            release.recover()
            check.assert_not_called()
        marker = release.STATE / ".scheduled-slot"
        advance(release.STATE, "2026-11-26T07:00")
        self.assertEqual(marker.read_text().strip(), slot)
        self.assertFalse(pending.exists())
        for filename in ("last-check.json", "last-scheduled.json", "last-success.json"):
            saved = json.loads((release.STATE / filename).read_bytes())
            self.assertEqual((saved["status"], saved["public_readback_batch"], saved["slot"]),
                             ("published", candidate, slot))
        manifest = public.parent / "manifest.json"
        release.write_json(manifest, json.loads(manifest.read_bytes()) | {"local_config": self.settings().versions})
        with (
            patch.object(release, "local_config_versions", return_value=self.settings().versions),
            patch.object(release, "check_public") as check,
        ):
            self.assertEqual(release.run("promote", candidate, self.settings(), {}), "unchanged")
            check.assert_called_once_with(public)

    def test_unknown_nas_pointer_preserves_pending_record(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        unknown = "20261126T000003000000Z"
        release.point("current", unknown)
        pending = release.STATE / "pending.json"
        release.write_json(pending, {"old": old, "version": candidate})
        with self.assertRaisesRegex(RuntimeError, "unknown release"):
            release.recover()
        self.assertEqual(release.current(), unknown)
        self.assertTrue(pending.exists())

    def test_failed_public_readback_restores_previous_batch(self):
        old = "20261126T000001000000Z"
        candidate = "20261126T000002000000Z"
        public = self.setup_release(old, "")
        self.setup_release(candidate, old)
        pending = release.STATE / "pending.json"
        for failure in (RuntimeError("missing file"), IncompleteRead(b"partial", 1)):
            with self.subTest(failure=failure):
                release.point("current", candidate)
                release.write_json(pending, {"old": old, "version": candidate})
                with patch.object(release, "check_public", side_effect=[failure, None]) as check:
                    with self.assertRaises(type(failure)):
                        release.recover()
                    self.assertEqual(check.call_args_list[-1].args, (public,))
                self.assertEqual(release.current(), old)
                self.assertFalse(pending.exists())


if __name__ == "__main__":
    unittest.main()
