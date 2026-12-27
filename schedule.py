from datetime import datetime, timedelta, timezone
from http.client import IncompleteRead
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
from threading import Event
from urllib.error import URLError

from configuration import schedule_settings
import prm_release


MARKER_ZONE = prm_release.MARKER_ZONE
SLOT_FORMAT = prm_release.SLOT_FORMAT


def due_slot(now, zone, slots):
    day = now.astimezone(zone).date()
    for offset in range(3):
        for slot in reversed(slots):
            local = datetime.combine(day - timedelta(days=offset), slot, zone)
            instant = local.astimezone(timezone.utc)
            if instant <= now and instant.astimezone(zone).replace(tzinfo=None) == local.replace(tzinfo=None):
                return local
    raise ValueError("No scheduled slot in the last three local calendar days")


def publish_slot(stop, slot):
    command = [sys.executable, "-m", "prm_release", "publish", "--slot", slot]
    for attempt in range(2):
        try:
            result = subprocess.run(command, timeout=840)
        except subprocess.TimeoutExpired:
            print("Scheduled publication reached its timeout", flush=True)
            return "timeout"
        print(f"Scheduled publication exited with status {result.returncode}", flush=True)
        if result.returncode != prm_release.TEMPORARY_FAILURE or attempt == 1 or stop.wait(30):
            return
        if (prm_release.STATE / "pending-prm-config.json").exists():
            return
        try:
            if prm_release.api("updates/current", timeout=5) is not None:
                return
        except (URLError, TimeoutError, ConnectionError, IncompleteRead, RuntimeError):
            return
        print("Retrying transient rule publication failure", flush=True)


def mark_attempt(state, recorded):
    with (state / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not any((state / name).exists() for name in ("pending.json", "pending-prm-config.json")):
            prm_release.advance_slot(state, recorded)


def main():
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    try:
        enabled, zone, slots = schedule_settings(os.environ)
    except ValueError as error:
        raise SystemExit(str(error)) from None
    if not enabled:
        print("Scheduled publication disabled", flush=True)
        stop.wait()
        return
    state = Path(os.environ.get("RULES_STATE", "/data/state"))
    marker = state / ".scheduled-slot"
    while not stop.is_set():
        if any((state / name).exists() for name in ("pending.json", "pending-prm-config.json")):
            try:
                result = subprocess.run([sys.executable, "-m", "prm_release", "reconcile"], timeout=840)
            except subprocess.TimeoutExpired:
                print("Pending rule reconciliation reached its timeout", flush=True)
            else:
                if result.returncode == 0:
                    continue
            stop.wait(60)
            continue
        slot = due_slot(datetime.now(timezone.utc), zone, slots)
        # Keep the on-disk marker in the previous release's fixed clock.
        recorded = slot.astimezone(MARKER_ZONE).strftime(SLOT_FORMAT)
        prior = marker.read_text().strip() if marker.exists() else ""
        if prior:
            datetime.strptime(prior, SLOT_FORMAT)
        if prior < recorded:
            print(f"Scheduled publication for {slot.strftime(SLOT_FORMAT)} {zone.key}", flush=True)
            slot_text = slot.strftime(SLOT_FORMAT)
            if publish_slot(stop, slot_text) == "timeout":
                prm_release.write_json(state / "last-scheduled-timeout.json",
                                       {"slot": slot_text, "status": "timeout_unconfirmed",
                                        "recorded_at": datetime.now(timezone.utc).isoformat()})
            mark_attempt(state, recorded)
        stop.wait(15)


if __name__ == "__main__":
    main()
