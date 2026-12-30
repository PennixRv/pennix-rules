import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import fcntl
import gzip
from hashlib import sha256
from http.client import IncompleteRead
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4
from zoneinfo import ZoneInfo

import yaml

import configuration
import rule_changes
import verify_release


BASE = Path(__file__).resolve().parent
STATE = Path(os.environ.get("RULES_STATE", BASE / "state"))
RELEASES = STATE / "releases"
POLICY_DIR = Path(os.environ.get("RULES_CONFIG", BASE))
MARKER_ZONE = ZoneInfo("Asia/Shanghai")
SLOT_FORMAT = "%Y-%m-%dT%H:%M"
GEO_FILES = configuration.GEO_FILES
CLIENTS = [{"id": "mihomo", "name": "Mihomo", "template": "mihomo-yaml"}]
GEO_FIELDS = ("geosite", "geoip", "mmdb", "asn")
ORIGIN = os.environ.get("RULES_ORIGIN_URL", "http://origin:8081/active").rstrip("/")
PRM = os.environ.get("PRM_URL", "http://prm:3001").rstrip("/")
VERSION = re.compile(r"\d{8}T\d{12}Z")
TEMPORARY_FAILURE = 75
# Keep one additional PRM source retry cycle inside the existing scheduler deadline.
PRM_UPDATE_TIMEOUT = 480


class ReviewRequired(RuntimeError):
    pass


def transient_network_error(error):
    if isinstance(error, HTTPError):
        return error.code in {408, 429} or 500 <= error.code <= 599
    return isinstance(error, (URLError, TimeoutError, ConnectionError, IncompleteRead))


def request(url, body=None, private=False, limit=64 << 20, timeout=45, *, formal=False):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if private:
        headers["Authorization"] = "Bearer " + os.environ["PRM_ADMIN_TOKEN"]
    with urlopen(Request(url, data=data, headers=headers), timeout=timeout) as response:
        if formal and (response.getcode() != 200 or response.geturl() != url):
            raise RuntimeError(f"Formal rule readback did not return a direct 200: {url}")
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise RuntimeError(f"Response exceeded size limit: {url}")
        return (raw, response.headers) if formal else raw


def api(path, body=None, timeout=45):
    try:
        raw = request(f"{PRM}/api/v1/{path}", body, private=True, timeout=timeout)
    except HTTPError as exc:
        if transient_network_error(exc):
            raise
        try:
            error = json.loads(exc.read(16384)).get("error", {})
        except (UnicodeError, ValueError):
            error = {}
        detail = error.get("details")
        raise RuntimeError(f"PRM {path}: HTTP {exc.code}, {error.get('code', '')} "
                           f"{error.get('message', '')} {detail or ''}".strip()) from None
    return json.loads(raw) if raw else None


def revision(repo, branch):
    ref = f"refs/heads/{branch}"
    response = subprocess.check_output(
        ["git", "ls-remote", "--exit-code", f"https://github.com/{repo}.git", ref],
        text=True, timeout=45,
    ).strip().split()
    if len(response) != 2 or response[1] != ref or not re.fullmatch("[a-f0-9]{40}", response[0]):
        raise RuntimeError(f"Unexpected ref for {repo}")
    return response[0]


def sources(policy):
    return {name: (repo, revision(repo, branch)) for name, (repo, branch) in policy["sources"].items()}


def resolve_source(entry, versions):
    if "repository" in entry:
        repository, commit = versions[entry["repository"]]
        path = entry["path"]
        return {key: value for key, value in entry.items() if key not in {"repository", "path"}} | {
            "url": f"https://raw.githubusercontent.com/{repository}/{commit}/{path}",
        }
    if "content" in entry or "ref" in entry:
        return entry
    raise ValueError("Expected a declared repository path, inline content or a provider reference")


def desired_rules(policy, versions):
    result = []
    for name, definition in policy["providers"].items():
        if not re.fullmatch(r"[a-z0-9-]+", name):
            raise ValueError(f"Invalid provider ID: {name}")
        if isinstance(definition, list):
            source, path, _ = definition
            definition = {"sources": [{"repository": source, "path": path}]}
        permitted = {key: definition[key] for key in ("merge", "ops") if key in definition}
        resolved = [resolve_source(entry, versions) for entry in definition["sources"]]
        result.append({"id": name, "name": name, "sources": resolved, "outputs": ["mihomo"]} | permitted)
    return result


def seed(policy, data):
    config = {
        "clients": CLIENTS,
        "rules": desired_rules(policy, policy["sources"]),
        "update": {"schedule": {"mode": "manual"}},
    }
    with (data / "config.yaml").open("x") as output:
        yaml.safe_dump(config, output, sort_keys=False)


def write_json(path, data):
    staged = path.with_suffix(".new")
    with staged.open("w") as output:
        output.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        output.flush()
        os.fsync(output.fileno())
    staged.replace(path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def advance_slot(state, value):
    """Advance the existing marker while the caller holds the publication lock."""
    marker = state / ".scheduled-slot"
    prior = marker.read_text().strip() if marker.exists() else ""
    if prior:
        datetime.strptime(prior, SLOT_FORMAT)
    if value > prior:
        staged = marker.with_suffix(".scheduled-slot.tmp")
        with staged.open("w") as output:
            output.write(value + "\n")
            output.flush()
            os.fsync(output.fileno())
        staged.replace(marker)
        directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def unpinned(rules):
    def without_revision(entry):
        url = entry.get("url")
        if not isinstance(url, str) or not url.startswith("https://raw.githubusercontent.com/"):
            return entry
        parts = url.split("/", 6)
        if len(parts) != 7:
            raise RuntimeError("Malformed PRM source URL")
        parts[5] = "{revision}"
        return entry | {"url": "/".join(parts)}

    return [rule | {"sources": [without_revision(entry) for entry in rule["sources"]]} for rule in rules]


def checked_config(observed, desired):
    if observed.get("clients") != CLIENTS or observed.get("update", {}).get("schedule") != {"mode": "manual"}:
        raise RuntimeError("Unexpected PRM client or schedule configuration")
    config_path = STATE / "managed-config.json"
    if config_path.exists():
        previous = json.loads(config_path.read_bytes())
        if observed == previous:
            return
        desired_config = previous | {"rules": desired}
        for kind in GEO_FIELDS:
            desired_config.pop(kind, None)
        if observed == desired_config:
            return
        raise RuntimeError("Unexpected PRM configuration drift from the last managed configuration")
    if unpinned(observed.get("rules", [])) != unpinned(desired):
        raise RuntimeError("PRM rule configuration differs from the declared baseline")
    legacy_raw = {"providers": [{"name": "loyalsoldier", "host": True}]}
    legacy_dat = {"providers": [legacy_raw["providers"][0] | {"clients": ["mihomo"]}]}
    for kind in GEO_FIELDS:
        allowed = (None, legacy_dat) if kind in ("geosite", "geoip") else (None, legacy_raw)
        if observed.get(kind) not in allowed:
            raise RuntimeError(f"Unexpected initial PRM {kind} configuration")


def rule_updates(existing, desired):
    by_id = {rule["id"]: rule for rule in existing}
    desired_ids = [rule["id"] for rule in desired]
    operations = [{"op": "remove_rule", "id": rule_id} for rule_id in by_id if rule_id not in desired_ids]
    current_order = [rule_id for rule_id in by_id if rule_id in desired_ids]
    for rule in desired:
        rule_id = rule["id"]
        if rule_id not in by_id:
            operations.append({"op": "add_rule", "value": rule})
            current_order.append(rule_id)
        elif by_id[rule_id] != rule:
            operations.append({"op": "update_rule", "id": rule_id, "value": rule})
    if current_order != desired_ids:
        operations.append({"op": "reorder_rules", "order": desired_ids})
    return operations


def wait_prm_update(job):
    deadline = monotonic() + PRM_UPDATE_TIMEOUT
    while (remaining := deadline - monotonic()) > 0:
        try:
            active = api("updates/current", timeout=min(5, remaining))
            if active is None and (remaining := deadline - monotonic()) > 0:
                record = api(f"updates/{job}", timeout=min(5, remaining))
                if record["id"] != job or not record.get("finished_at"):
                    raise RuntimeError(f"PRM update {job} has no confirmed terminal record")
                return record
            if active is not None and active["id"] != job:
                raise RuntimeError(f"Another PRM update displaced {job}")
        except (OSError, IncompleteRead) as exc:
            if not transient_network_error(exc):
                raise
        if (remaining := deadline - monotonic()) > 0:
            sleep(min(2, remaining))
    raise RuntimeError(f"PRM update {job} has no confirmed result within {PRM_UPDATE_TIMEOUT} seconds")


def update(policy, report, versions=None, *, resolved=None):
    patch_state = STATE / "pending-prm-config.json"
    if patch_state.exists():
        raise RuntimeError("Pending PRM write requires reconcile; do not resend")
    if versions is None:
        versions = sources(policy)
    report["sources"] = versions
    desired = resolved if resolved is not None else desired_rules(policy, versions)
    if api("updates/current") is not None:
        raise RuntimeError("An existing PRM job must settle before applying rule configuration")
    initial = api("config")
    running = initial["config"]
    checked_config(running, desired)
    report["previous_provider_layout_matches"] = unpinned(running["rules"]) == unpinned(desired)
    operations = rule_updates(running["rules"], desired)
    for kind in GEO_FIELDS:
        if kind in running:
            operations.append({"op": f"update_{kind}", "value": None})
    expected = running | {"rules": desired}
    for kind in GEO_FIELDS:
        expected.pop(kind, None)
    if operations:
        write_json(patch_state, {"stage": "patch", "before": running, "after": expected,
                                "version": initial["version"], "operation": operation_context(report)})
        api("config/patch", {"version": initial["version"], "ops": operations})
    config = api("config")
    if config["config"] != expected:
        raise RuntimeError("PRM effective rules did not match the resolved configuration")
    write_json(STATE / "managed-config.json", expected)
    # The POST may take effect even if the response does not arrive.
    report["prm_update_status"] = "unconfirmed"
    intent = {"stage": "update", "config": config, "sources": versions, "desired": desired,
              "operation": operation_context(report)}
    write_json(patch_state, intent)
    job = api("updates", {"scope": "all"})["id"]
    write_json(patch_state, intent | {"job": job})
    report["prm_job"] = job
    status = wait_prm_update(job)
    report["prm_update_status"] = status["status"]
    validate_terminal(status, desired, report, intent)
    # A crash after the POST but before staging must not replay the same scheduled job.
    if report.get("slot_marker"):
        close_prm_intent(intent, report | {"status": "interrupted", "detail": "PRM settled; publication not yet confirmed"})
    else:
        patch_state.unlink()
    return versions, config, job


def validate_update(status, desired, report):
    issues = status["issues"]
    failed = {issue["subject"] for issue in issues if issue["stage"] == "rule"}
    partial = (
        status["status"] == "completed_with_errors" and issues
        and all(issue["stage"] == "rule" for issue in issues)
        and failed <= {rule["id"] for rule in desired}
        and status["rules_failed"] == len(failed)
        and status["rules_succeeded"] + len(failed) == len(desired)
    )
    if status["scope"] != "all" or not (partial or (
        status["status"] == "completed" and status["rules_succeeded"] == len(desired) and not issues
    )):
        summary = [f'{issue["stage"]}/{issue["subject"]}: {issue["message"]}' for issue in issues[:4]]
        raise RuntimeError(f"PRM update {status.get('id', '?')} {status['status']}: {summary or status.get('warnings', [])[:4]}")
    if partial:
        report["rule_failures"] = {name: [i["message"] for i in issues if i["subject"] == name] for name in sorted(failed)}


def operation_context(report):
    return {key: report[key] for key in ("slot", "slot_marker", "initial_release", "started") if key in report}


def close_prm_intent(pending, report):
    for key, value in pending.get("operation", {}).items():
        if key in ("slot", "slot_marker"):
            report[key] = value
    finish_report(report)
    if report.get("slot_marker"):
        advance_slot(STATE, report["slot_marker"])
    (STATE / "pending-prm-config.json").unlink()


def validate_terminal(status, desired, report, pending):
    if status.get("scope") != "all" or status.get("status") not in {
            "completed", "completed_with_errors", "failed", "cancelled"}:
        raise RuntimeError("PRM terminal result is not a recognized result of the original all-scope job")
    try:
        validate_update(status, desired, report)
    except RuntimeError as error:
        report.update(status="failed", detail=str(error))
        close_prm_intent(pending, report)
        raise


def reconcile_prm(report):
    path = STATE / "pending-prm-config.json"
    if not path.exists():
        return
    pending = json.loads(path.read_bytes())
    observed = api("config")
    if pending.get("stage") == "update":
        if not pending.get("job") or observed != pending["config"]:
            raise RuntimeError("Pending PRM update is unknown or its configuration changed; do not resend")
        status = wait_prm_update(pending["job"])
        report.update(prm_job=pending["job"], prm_update_status=status["status"])
        validate_terminal(status, pending["desired"], report, pending)
    elif observed["config"] == pending["after"]:
        write_json(STATE / "managed-config.json", observed["config"])
    else:
        raise RuntimeError("Pending PRM patch has no confirmed effect; do not resend")
    report["status"] = "interrupted"
    report["detail"] = "PRM write settled without publishing a candidate; the original operation has ended"
    close_prm_intent(pending, report)
    return True


def geo_record(definition, version):
    if definition["method"] == "github":
        if not re.fullmatch("[a-f0-9]{40}", version):
            raise ValueError("Invalid GitHub Geo version")
        repo = definition["repository"]
        url = f"https://raw.githubusercontent.com/{repo}/{version}/{definition['path']}"
        source = repo
    else:
        if not re.fullmatch(r"[0-9]{4}-(?:0[1-9]|1[0-2])", version):
            raise ValueError("Invalid DB-IP version")
        url = f"https://download.db-ip.com/free/dbip-{definition['kind']}-lite-{version}.mmdb.gz"
        source = "DB-IP Lite"
    record = {"source": source, "version": version, "url": url, "definition": definition}
    if definition["license"] is not None:
        record["license"] = definition["license"]
    return record


def geo_identity(name, record):
    definition = record.get("definition")
    if definition is None:
        # Only the layouts emitted by v0.1.5 supply enough provenance to infer a branch or monthly kind.
        legacy = {"GeoSite.dat": "Loyalsoldier/v2ray-rules-dat", "GeoIP.dat": "v2fly/geoip"}
        source = record.get("source")
        if name in legacy and source == legacy[name]:
            definition = {"method": "github", "repository": source, "branch": "release", "path": name.lower(),
                          "license": "CC BY-SA 4.0" if name == "GeoIP.dat" else None}
        elif name in configuration.DB_IP and source == "DB-IP Lite":
            definition = {"method": "db-ip", "kind": configuration.DB_IP[name], "license": "CC BY 4.0"}
        else:
            return None
    try:
        configuration.geo_definition(name, definition, name)
        expected = geo_record(definition, record["version"])
    except (KeyError, TypeError, ValueError):
        return None
    return definition if all(record.get(key) == expected.get(key) for key in ("source", "url", "license")) else None


def geo_identities(geo):
    return {name: geo_identity(name, geo.get(name, {})) for name in GEO_FILES}


def geo_changes(definitions, prior_geo):
    identities = geo_identities(prior_geo)
    return [name for name in definitions if identities[name] != definitions[name]]


def geo_versions(definitions, prior_geo, failures):
    wanted = {}
    for name, definition in definitions.items():
        if definition["method"] == "db-ip":
            wanted[name] = datetime.now(timezone.utc).strftime("%Y-%m")
            continue
        try:
            wanted[name] = revision(definition["repository"], definition["branch"])
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            if geo_identity(name, prior_geo.get(name, {})) != definition:
                raise
            wanted[name] = prior_geo[name]["version"]
            failures[name] = str(exc)
    return wanted


def fetch_geo(name, record):
    url = record["url"]
    if record["definition"]["method"] != "db-ip":
        return request(url)
    result = subprocess.run(
        ["curl", "-fsSL", "--max-time", "35", "--max-filesize", str(32 << 20), url],
        capture_output=True, timeout=40,
    )
    if result.returncode:
        raise RuntimeError(f"DB-IP {name} {record['version']}: {result.stderr.decode(errors='replace').strip()}")
    with gzip.GzipFile(fileobj=BytesIO(result.stdout)) as compressed:
        return compressed.read((64 << 20) + 1)


def collect_geo(definitions, public, prior, prior_geo, wanted=None, failures=None):
    if failures is None:
        failures = {}
    if wanted is None:
        wanted = geo_versions(definitions, prior_geo, failures)
    result = {}
    for name in GEO_FILES:
        definition = definitions[name]
        previous = prior_geo.get(name, {})
        compatible = geo_identity(name, previous) == definition
        record = geo_record(definition, wanted[name])
        target = public / name
        try:
            if compatible and previous.get("version") == wanted[name]:
                shutil.copyfile(prior / name, target)
            else:
                raw = fetch_geo(name, record)
                if name.endswith(".mmdb") and (len(raw) > 64 << 20 or b"\xab\xcd\xefMaxMind.com" not in raw[-131072:]):
                    raise ValueError(f"Invalid {name} MMDB")
                target.write_bytes(raw)
        except (OSError, ValueError, RuntimeError, EOFError, IncompleteRead, subprocess.TimeoutExpired) as exc:
            if not compatible:
                raise
            shutil.copyfile(prior / name, target)
            record = geo_record(definition, previous["version"])
            failures[name] = str(exc)
            if definition["method"] == "db-ip":
                record["pending_month"] = wanted[name]
        result[name] = record
    return result


def current():
    link = STATE / "current"
    if not link.is_symlink():
        if link.exists():
            raise RuntimeError("NAS current release path is not a symlink")
        return ""
    target = link.readlink()
    if not VERSION.fullmatch(target.name) or target != Path("releases") / target.name:
        raise RuntimeError("NAS current release points outside the managed batches")
    return target.name


def release_version():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def point(name, version):
    if not version:
        (STATE / name).unlink(missing_ok=True)
        return
    pending = STATE / f".{name}-{uuid4().hex}"
    pending.symlink_to(Path("releases") / version)
    try:
        pending.replace(STATE / name)
    finally:
        pending.unlink(missing_ok=True)


def check_public(release):
    check_readback_origin()
    files = release_files(release.parent)
    formal = os.environ.get("RULES_FORMAL_READBACK") == "1"
    if formal:
        geo = json.loads((release.parent / "manifest.json").read_bytes())["geo"]
    for name in files:
        if formal:
            body, headers = request(f"{ORIGIN}/{name}", formal=True)
            if name in GEO_FILES:
                check_attribution(name, geo[name], headers)
        else:
            body = request(f"{ORIGIN}/{name}")
        if body != (release / name).read_bytes():
            raise RuntimeError(f"Public content differs: {name}")


def check_attribution(name, record, headers):
    definition = geo_identity(name, record)
    if definition is None:
        raise ValueError(f"Unverifiable published Geo source: {name}")
    source = (f"https://github.com/{definition['repository']}" if definition["method"] == "github"
              else f"https://db-ip.com/db/download/ip-to-{definition['kind']}-lite")
    links = {(url, relation) for value in headers.get_all("Link", [])
             for url, relation in re.findall(r'<([^>]+)>;\s*rel="([^"]+)"', value)}
    license_url = {"CC BY 4.0": "https://creativecommons.org/licenses/by/4.0/",
                   "CC BY-SA 4.0": "https://creativecommons.org/licenses/by-sa/4.0/"}
    license_name = definition["license"]
    attribution = headers.get("X-Geo-Attribution", "")
    if ((source, "via") not in links or not attribution.strip()
            or (definition["method"] == "db-ip" and "https://db-ip.com" not in attribution)
            or (license_name is not None and (license_url.get(license_name), "license") not in links)):
        raise ValueError(f"Public Geo attribution differs from the verified source: {name}")


def check_readback_origin():
    if os.environ.get("RULES_FORMAL_READBACK") == "1":
        url = urlsplit(ORIGIN)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.query or url.fragment):
            raise ValueError("Formal rules readback requires an explicit HTTPS origin")


def release_files(release):
    metadata = json.loads((release / "manifest.json").read_bytes())
    files = metadata["files"]
    required_geo = set(GEO_FILES)
    if not required_geo.issubset(files) or len(files) != len(set(files)) or not all(
        name in required_geo or re.fullmatch(r"rules/mihomo/[a-z0-9-]+\.yaml", name)
        for name in files
    ):
        raise ValueError("Release file manifest is invalid")
    public = release / "public"
    actual = {
        str(path.relative_to(public)) for path in public.rglob("*")
        if path.is_file() and not path.is_symlink()
    }
    if actual != set(files):
        raise ValueError("Release files differ from the manifest")
    return files


def release_assets(release, files):
    return {name: sha256((release / name).read_bytes()).hexdigest()
            for name in ("rules.yaml", *(f"public/{file}" for file in files))}


def verified_assets(release):
    files = release_files(release)
    metadata = json.loads((release / "manifest.json").read_bytes())
    if metadata.get("version") != release.name:
        raise RuntimeError("Rule batch identity differs from its manifest")
    if not metadata.get("assets") or release_assets(release, files) != metadata["assets"]:
        raise RuntimeError("Rule assets differ from the original verified asset inventory")
    bundle = yaml.safe_load((release / "rules.yaml").read_bytes())
    provider_inputs(metadata, None, providers=bundle["rule-providers"])
    return metadata


def finish_report(report):
    report["finished"] = datetime.now(timezone.utc).isoformat()
    report["current_release"] = current()
    write_json(STATE / "last-check.json", report)
    if report.get("slot"):
        write_json(STATE / "last-scheduled.json", report)
    if report.get("status") in {"published", "unchanged", "rolled-back"}:
        write_json(STATE / "last-success.json", report)


def settle_pending(pending, record, readback, status, report=None):
    result = dict(record.get("report") or {"action": "reconcile", "initial_release": record["old"]})
    result.update(candidate=record["version"], status=status, settled_candidate=record["version"])
    result.pop("public_readback_batch", None)
    result.pop("public_check_day", None)
    if readback:
        result["public_readback_batch"] = readback
        if result.get("slot"):
            result["public_check_day"] = result["slot"][:10]
    if status == "failed":
        result["detail"] = "Candidate readback failed; publication was reverted"
    finish_report(result)
    if result.get("slot_marker"):
        advance_slot(STATE, result["slot_marker"])
    pending.unlink()
    if report is not None:
        report.clear()
        report.update(result)
    return result


def recover(report=None):
    pending = STATE / "pending.json"
    if not pending.exists():
        return
    record = json.loads(pending.read_bytes())
    old, version = record["old"], record["version"]
    fallback = record.get("fallback", old)
    previous = record.get("previous", old)
    live = current()
    if live not in (old, version, fallback):
        raise RuntimeError("NAS points to an unknown release")
    if live == version and not record.get("reverting"):
        try:
            verified_assets(RELEASES / version)
            if previous:
                verified_assets(RELEASES / previous)
            check_public(RELEASES / version / "public")
        except (OSError, RuntimeError, ValueError, IncompleteRead):
            record["reverting"] = True
            write_json(pending, record)
            if fallback:
                if not eligible_geo(verified_assets(RELEASES / fallback)):
                    raise RuntimeError("Fallback has an unverifiable Geo source")
            point("current", fallback)
            if fallback != old:
                point("previous", "")
            if fallback:
                check_public(RELEASES / fallback / "public")
            settle_pending(pending, record, fallback, "failed", report)
            raise
        point("previous", previous)
        status = "rolled-back" if record.get("report", {}).get("action") == "rollback" else "published"
        return settle_pending(pending, record, version, status, report)
    if record.get("reverting") and live == version:
        if fallback:
            if not eligible_geo(verified_assets(RELEASES / fallback)):
                raise RuntimeError("Fallback has an unverifiable Geo source")
        point("current", fallback)
        live = fallback
    if live:
        verified_assets(RELEASES / live)
        check_public(RELEASES / live / "public")
    if live != old:
        point("previous", "")
    return settle_pending(pending, record, live, "failed" if record.get("reverting") else "interrupted", report)


def stage(config, report, reviewed=None):
    if (STATE / "pending.json").exists():
        raise RuntimeError("Resolve the pending publication before staging")
    version = release_version()
    release = RELEASES / version
    release.mkdir()
    report["candidate"] = version
    try:
        build_release(config, report, release, reviewed)
    except BaseException:
        shutil.rmtree(release)
        raise
    return version


def eligible_geo(metadata):
    return all(geo_identities(metadata.get("geo", {})).values())


def local_config_versions():
    return {name: sha256((POLICY_DIR / name).read_bytes()).hexdigest()
            for name in configuration.FILES}


def check_configuration_version(versions):
    if versions != local_config_versions():
        raise RuntimeError("Local rule inputs changed after candidate validation")


def automatic_inputs(config, report, metadata):
    policy = config.policy
    changes = geo_changes(policy["geo_sources"], metadata["geo"])
    if changes:
        report["geo_source_changes"] = changes
        raise ReviewRequired(f"Geo source definition changed for {', '.join(changes)}; stage and promote a candidate")
    observed = {}
    failures = {}
    for name, (repo, branch) in policy["sources"].items():
        try:
            observed[name] = [repo, revision(repo, branch)]
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            previous = metadata["sources"].get(name)
            if not previous or previous[0] != repo:
                raise
            observed[name] = previous
            failures[name] = str(exc)
    geo_failures = {}
    geo = geo_versions(policy["geo_sources"], metadata["geo"], geo_failures)
    report.update({"source_failures": failures, "geo_failures": geo_failures})
    return {"sources": observed, "geo": geo, "local_config": config.versions}


def memoizable(report):
    return not any(report.get(key) for key in ("source_failures", "geo_failures", "rule_failures", "output_failures"))


def migration_fallback(old, candidate, probes):
    source = RELEASES / old
    staged = RELEASES / candidate
    metadata = verified_assets(source)
    verified_assets(staged)
    if eligible_geo(metadata):
        return old
    new = json.loads((staged / "manifest.json").read_bytes())
    if not eligible_geo(new):
        raise RuntimeError("Replacement IP files have not been validated for rollback")
    version = release_version()
    fallback = RELEASES / version
    public = fallback / "public"
    try:
        public.mkdir(parents=True)
        for name in release_files(source):
            origin = staged if name in GEO_FILES else source
            target = public / name
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(origin / "public" / name, target)
        shutil.copyfile(source / "rules.yaml", fallback / "rules.yaml")
        bundle = yaml.safe_load((fallback / "rules.yaml").read_bytes())
        verify_release.check_core(fallback, public, bundle["rule-providers"], bundle["rules"],
                                  metadata.get("probes", probes))
        files = metadata["files"]
        write_json(fallback / "manifest.json", metadata | {
            "version": version, "base": old, "geo": new["geo"], "fallback_for": candidate,
            "assets": release_assets(fallback, files),
        })
        release_files(fallback)
    except Exception:
        shutil.rmtree(fallback)
        raise
    return version


def provider_inputs(metadata, policy, *, providers=None):
    if not metadata.get("rule_inputs"):
        raise ReviewRequired("Previous rule_inputs are missing; original input evidence is required")
    inputs = metadata["rule_inputs"]
    if (providers is not None and set(inputs) != set(providers)) or any(
            not isinstance(rule, dict) or rule.get("id") != name
            or not isinstance(rule.get("sources"), list) or not rule["sources"]
            or any(not isinstance(entry, dict) or not ({"url", "ref", "content"} & entry.keys())
                   or ("ref" in entry and entry["ref"] not in inputs)
                   or ("url" in entry and not isinstance(entry["url"], str))
                   for entry in rule.get("sources", ()))
            for name, rule in inputs.items()):
        raise ReviewRequired("Previous rule_inputs do not completely describe the accepted bundle")
    return inputs


def reviewed_inputs(policy, pins, previous, advancing):
    if (not isinstance(advancing, list) or len(advancing) != len(set(advancing))
            or any(not isinstance(name, str) or name not in policy["providers"].keys() | previous.keys()
                   for name in advancing)):
        raise ReviewRequired("Name the reviewed rule providers in advance")
    desired = fixed_provider_versions(desired_rules(policy, pins),
                                     {name: value for name, value in previous.items() if name not in advancing})
    candidate = {rule["id"]: rule for rule in desired}

    def upstream(rule):
        return [{key: entry[key] for key in ("url", "ref") if key in entry}
                for entry in rule.get("sources", ()) if "url" in entry or "ref" in entry]

    changed = {name for name in previous.keys() | candidate.keys()
               if upstream(previous.get(name, {})) != upstream(candidate.get(name, {}))}
    affected = set(changed)
    while True:
        parents = {name for graph in (previous, candidate) for name, rule in graph.items()
                   if any(entry.get("ref") in affected for entry in rule.get("sources", ()))}
        if parents <= affected:
            break
        affected.update(parents)
    missing = affected - set(advancing)
    if missing:
        raise ReviewRequired("Upstream changes require advance: " + ", ".join(sorted(missing)))
    return desired


def fixed_provider_versions(desired, previous):
    def unversioned(entry):
        return unpinned([{"sources": [entry]}])[0]["sources"][0].get("url")

    for rule in desired:
        known = {
            unversioned(entry): entry["url"]
            for entry in previous.get(rule["id"], {}).get("sources", ()) if "url" in entry
        }
        rule["sources"] = [
            entry | {"url": known[unversioned(entry)]} if unversioned(entry) in known else entry
            for entry in rule["sources"]
        ]
    return desired


def read_provider(raw):
    payload = yaml.safe_load(raw)["payload"]
    if not isinstance(payload, list) or not payload or any(not isinstance(item, str) for item in payload):
        raise ValueError("Invalid PRM rule payload")
    return {"type": "inline", "behavior": "classical", "payload": payload}


def dependent_providers(failed, inputs):
    held = set(failed)
    while True:
        urls = {entry["url"] for name in held for entry in inputs[name]["sources"] if "url" in entry}
        references = {entry["ref"] for name in held for entry in inputs[name]["sources"] if "ref" in entry}
        # A retained provider's bytes describe the old revisions of its references, too.
        more = (references | {
            name for name, rule in inputs.items()
            if any(entry.get("ref") in held or entry.get("url") in urls for entry in rule["sources"])
        }) - held
        if not more:
            return held
        held.update(more)


def review_providers(changes, old, bundle):
    changed = {
        name for name, value in bundle["rule-providers"].items()
        if value != old["rule-providers"].get(name)
    }
    failed = set()
    for row in changes:
        if row["status"] in {"review", "conditional"}:
            implicated = {row["previous_provider"], row["candidate_provider"]} & changed
            if not implicated:
                raise ReviewRequired("Routing difference cannot be attributed to a changed provider")
            failed.update(implicated)
    return failed


def allowed_probes(changes, side):
    probes = {}
    for item in changes:
        if item["status"] != "allowed" or item["kind"] not in {"domain", "ipv4", "ipv6"}:
            continue
        provider = item[f"{side}_provider"]
        match = f"RuleSet({provider})" if provider else "Match"
        for sample in item["samples"]:
            addresses = rule_changes.interval(sample) if item["kind"] in {"ipv4", "ipv6"} else ()
            hosts = [f"[{value}]" if value.version == 6 else str(value)
                     for value in addresses] if addresses else [sample]
            for host in hosts:
                probes[host] = (match, item[f"{side}_target"])
    return probes


def build_release(settings, report, release, reviewed=None):
    policy = settings.policy
    definitions = policy["geo_sources"]
    base = current()
    prior = (RELEASES / base / "public") if base else None
    prior_metadata = verified_assets(prior.parent) if prior else {}
    old_bundle = yaml.safe_load((prior.parent / "rules.yaml").read_bytes()) if prior else None
    prior_inputs = provider_inputs(prior_metadata, policy, providers=old_bundle["rule-providers"]) if prior else {}
    prior_geo = prior_metadata.get("geo", {})
    probes = settings.probes
    prior_probes = prior_metadata.get("probes", probes)
    pins = resolved = None
    observed = report.get("input_snapshot")
    changes_to_geo = geo_changes(definitions, prior_geo) if prior else []
    if changes_to_geo:
        report["geo_source_changes"] = changes_to_geo
        if reviewed is not None:
            raise ReviewRequired("Stage changed Geo sources separately from reviewed rule changes")
        if any(definitions[name]["license"] is None for name in changes_to_geo):
            raise ValueError("A changed Geo source requires a redistribution license")
    if reviewed is None:
        for key, old_guard in prior_probes["guards"].items():
            guard = probes["guards"].get(key, {})
            if old_guard["provider"] != guard.get("provider") or set(old_guard.get("domains", ())) - set(
                guard.get("domains", ())
            ):
                raise ReviewRequired(f"Protected probe {key} changed; stage reviewed rules")
    if reviewed is not None:
        if not isinstance(reviewed, dict) or reviewed.get("base") != base:
            raise ReviewRequired("Reviewed rules reference a different current batch")
        if not isinstance(reviewed.get("bundle"), dict):
            raise ReviewRequired("Reviewed rules require the complete expected bundle")
        manual_upstream = prior and "sources" in reviewed
        if prior and reviewed.get("advance") and not manual_upstream:
            raise ReviewRequired("advance requires explicit reviewed sources pins")
        pins = reviewed.get("sources") if manual_upstream or not prior else prior_metadata["sources"]
        if not isinstance(pins, dict) or pins.keys() != policy["sources"].keys() or any(
            not isinstance(pin, (tuple, list)) or len(pin) != 2
            or pin[0] != policy["sources"][key][0]
            or not isinstance(pin[1], str) or not re.fullmatch("[a-f0-9]{40}", pin[1])
            for key, pin in pins.items()
        ):
            raise ReviewRequired("Reviewed rules require fixed revisions for all declared repositories")
        report["reviewed_base"] = base
        if prior:
            resolved = reviewed_inputs(policy, pins, prior_inputs,
                                       reviewed.get("advance", []))
    elif prior is None:
        raise ReviewRequired("First publication requires an independent reviewed bundle")

    if not prior and any(definition["license"] is None for definition in definitions.values()):
        raise ReviewRequired("First publication requires a verified redistribution license for each Geo source")

    if observed:
        pins = observed["sources"]
    if resolved is None:
        versions, config, job = update(policy, report, pins)
    else:
        versions, config, job = update(policy, report, pins, resolved=resolved)
    public = release / "public"
    rule_files = public / "rules/mihomo"
    rule_files.mkdir(parents=True, exist_ok=False)
    providers = {}
    old = yaml.safe_load((prior.parent / "rules.yaml").read_bytes()) if prior else None
    held = set(report.get("rule_failures", ()))
    inputs = {rule["id"]: rule for rule in config.get("config", {}).get("rules", ())}
    previous_inputs = prior_inputs if prior and not reviewed else {}

    def keep_previous(names):
        if not prior or reviewed is not None:
            raise RuntimeError("Reviewed candidate must compile all rule providers")
        if not prior_metadata.get("rule_inputs") and not report.get("previous_provider_layout_matches"):
            raise RuntimeError("Previous rule layout cannot be verified")
        for name in dependent_providers(names, inputs):
            if name not in previous_inputs or unpinned([previous_inputs[name]]) != unpinned([inputs[name]]):
                raise RuntimeError(f"Previous rule inputs cannot be verified for {name}")
            raw = (prior / "rules/mihomo" / f"{name}.yaml").read_bytes()
            if read_provider(raw) != old["rule-providers"].get(name):
                raise RuntimeError(f"Previous rule content differs from the accepted bundle for {name}")
            (rule_files / f"{name}.yaml").write_bytes(raw)
            providers[name] = old["rule-providers"][name]
            report.setdefault("retained_providers", {})[name] = previous_inputs[name]["sources"]
        return set(report["retained_providers"])

    if held:
        held = keep_previous(held)
    for name in policy["providers"]:
        if name in held:
            continue
        try:
            raw = request(f"{PRM}/rules/mihomo/{name}.yaml")
            providers[name] = read_provider(raw)
        except (OSError, RuntimeError, IncompleteRead, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
            if not prior or reviewed is not None:
                raise
            report.setdefault("output_failures", {})[name] = str(exc)
            held = keep_previous(held | {name})
            continue
        (rule_files / f"{name}.yaml").write_bytes(raw)
    if reviewed is not None and prior is not None:
        for name in GEO_FILES:
            shutil.copyfile(prior / name, public / name)
        geo_versions = prior_geo
    else:
        geo_versions = collect_geo(definitions, public, prior, prior_geo, observed["geo"] if observed else None,
                                   report.setdefault("geo_failures", {}))
    report["geo"] = geo_versions
    if (api("updates/current") is not None
            or api("updates?limit=1")["items"][0]["id"] != job or api("config") != config):
        raise RuntimeError("PRM config or output changed during collection")
    rules = [*policy["early_rules"], *settings.household, *policy["rules"]]
    if prior is not None and reviewed is None:
        while True:
            try:
                verify_release.check_policy(providers, rules, probes["guards"], converged=True)
            except verify_release.ProtectedProviderError as error:
                if (error.provider in held
                        or providers[error.provider] == old["rule-providers"].get(error.provider)):
                    raise
                report.setdefault("protection_failures", {})[error.provider] = str(error)
                held = keep_previous(held | {error.provider})
            else:
                break
    providers = {name: providers[name] for name in policy["providers"]}
    bundle = {"rule-providers": providers, "rules": rules}
    if reviewed is not None and bundle != reviewed["bundle"]:
        raise ReviewRequired("Compiled rules differ from the complete reviewed bundle")
    changes = []
    if prior is not None:
        if reviewed is None and (old["rules"] != rules or old["rule-providers"].keys() != providers.keys()):
            raise ReviewRequired("Changes to routing order, household rules or rule inventory require a reviewed bundle")
        automatic = policy["automatic_updates"]
        country = nullcontext()
        if reviewed is None and automatic.get("domestic_ip"):
            import maxminddb
            try:
                country = maxminddb.open_database(prior / "Country.mmdb")
            except (OSError, ValueError) as exc:
                report["country_check_unavailable"] = str(exc)
        with country as reader:
            changes = rule_changes.compare(old, bundle, automatic=automatic, country=reader)
            report["rule_changes"] = changes
            # Holding a higher-priority provider can reveal a changed rule below it.
            while reviewed is None and (unapproved := [
                row for row in changes if row["status"] in {"review", "conditional"}
            ]):
                blocked = review_providers(unapproved, old, bundle)
                if not blocked - held:
                    raise ReviewRequired("Cannot eliminate unapproved routing changes by retaining providers")
                report.setdefault("reviewed_out", []).extend(unapproved)
                held = keep_previous(held | blocked)
                changes = rule_changes.compare(old, bundle, automatic=automatic, country=reader)
        report["rule_changes"] = changes
    verify_release.check_core(release, public, providers, rules, probes, converged=True,
                              additional=allowed_probes(changes, "candidate"))
    if prior is not None:
        verify_release.check_core(release, prior, providers, rules, probes, converged=True)
        verify_release.check_core(release, public, old["rule-providers"], old["rules"], prior_probes,
                                  additional=allowed_probes(changes, "previous"))
    (release / "rules.yaml").write_text(yaml.safe_dump(bundle, allow_unicode=True, sort_keys=False))
    actual_inputs = {name: previous_inputs[name] if name in held else value for name, value in inputs.items()}
    metadata = {"version": release.name, "base": base, "sources": versions, "geo": geo_versions, "job": job,
                "rule_inputs": actual_inputs, "local_config": settings.versions, "probes": probes,
                "files": [str(p.relative_to(public)) for p in sorted(public.rglob("*")) if p.is_file()]}
    metadata["assets"] = release_assets(release, metadata["files"])
    write_json(release / "manifest.json", metadata)


def publish(version, probes, rollback=False, *, report=None):
    old = current()
    release = RELEASES / version
    metadata = verified_assets(release)
    files = release_files(release)
    public = release / "public"
    if version == old:
        check_public(public)
        return "unchanged"
    if not rollback and metadata.get("base") != old:
        raise RuntimeError("Staged release was verified against a different current batch")
    if old:
        previous = RELEASES / old
        old_manifest = verified_assets(previous)
        if (files == old_manifest["files"]
                and metadata.get("rule_inputs") == old_manifest.get("rule_inputs")
                and metadata.get("sources") == old_manifest.get("sources")
                and geo_identities(metadata.get("geo", {})) == geo_identities(old_manifest.get("geo", {}))
                and metadata.get("probes") == old_manifest.get("probes")
                and (release / "rules.yaml").read_bytes() == (previous / "rules.yaml").read_bytes()
                and all((public / f).read_bytes() == (previous / "public" / f).read_bytes() for f in files)):
            check_public(previous / "public")
            if not rollback:
                shutil.rmtree(release)
            return "unchanged"
    fallback = migration_fallback(old, version, probes) if old else ""
    record = {"old": old, "version": version, "fallback": fallback, "previous": fallback}
    if report is not None:
        record["report"] = report
    write_json(STATE / "pending.json", record)
    point("current", version)
    recover(report)
    keep = {current()}
    previous_link = STATE / "previous"
    if previous_link.is_symlink():
        keep.add(previous_link.readlink().name)
    for path in RELEASES.iterdir():
        if VERSION.fullmatch(path.name) and path.is_dir() and not path.is_symlink() and path.name not in keep:
            shutil.rmtree(path)
    return "rolled-back" if rollback else "published"


def run(action, version, settings, report, reviewed=None):
    if reviewed is not None and action != "stage":
        raise ValueError("Reviewed rules may only be staged for explicit promotion")
    if (STATE / "pending-prm-config.json").exists():
        raise RuntimeError("Resolve the pending PRM write with reconcile before any new operation")
    if action in ("publish", "promote", "rollback"):
        settled = recover()
        if action == "publish" and report.get("slot_marker") and settled and (
                report["slot_marker"] == settled.get("slot_marker")):
            report.clear()
            report.update(settled)
            if settled["status"] not in {"published", "rolled-back"}:
                raise RuntimeError("Recovered publication did not adopt the candidate")
            return settled["status"]
    if action in ("promote", "rollback"):
        report["candidate"] = version
        metadata = json.loads((RELEASES / version / "manifest.json").read_bytes())
        if action == "rollback":
            previous = STATE / "previous"
            if not previous.is_symlink() or previous.readlink().name != version:
                raise RuntimeError("Rollback must name the retained previous batch")
            if not eligible_geo(metadata):
                raise RuntimeError("Rollback assets have a retired or unverifiable Geo source")
        else:
            if metadata.get("local_config") != settings.versions:
                raise RuntimeError("Candidate configuration differs; stage a new candidate")
            check_configuration_version(settings.versions)
            if "assets" not in metadata and metadata.get("base") == current():
                raise RuntimeError("Candidate has no verified asset inventory; stage a new candidate")
        status = publish(version, settings.probes, rollback=action == "rollback", report=report)
        report["public_readback_batch"] = current()
        return status
    if action == "adopt-config":
        policy = settings.policy
        observed = api("config")["config"]
        checked_config(observed, desired_rules(policy, policy["sources"]))
        write_json(STATE / "managed-config.json", observed)
        return "configuration-recorded"
    base = current()
    if action == "publish" and base:
        prior = RELEASES / base
        metadata = verified_assets(prior)
        slot = report.get("slot")
        last_scheduled = STATE / "last-scheduled.json"
        if slot:
            previous = json.loads(last_scheduled.read_bytes()) if last_scheduled.exists() else {}
            check_public(prior / "public")
            report["public_readback_batch"] = base
            report["public_check_day"] = slot[:10]
        report["input_snapshot"] = automatic_inputs(settings, report, metadata)
        if slot:
            if (
                previous.get("status") in {"published", "unchanged", "review"}
                and previous.get("current_release") == base
                and previous.get("input_snapshot") == report["input_snapshot"]
                and memoizable(previous) and memoizable(report)
            ):
                for key in ("retained_providers", "protection_failures", "reviewed_out", "rule_changes", "detail"):
                    if key in previous:
                        report[key] = previous[key]
                report["skipped_build"] = True
                return "review" if previous["status"] == "review" else "unchanged"
    candidate = stage(settings, report, reviewed)
    try:
        check_configuration_version(settings.versions)
    except (OSError, RuntimeError):
        shutil.rmtree(RELEASES / candidate)
        raise
    if action != "publish":
        return "staged"
    status = publish(candidate, settings.probes, report=report)
    report["public_readback_batch"] = current()
    if report.get("slot"):
        report["public_check_day"] = report["slot"][:10]
    return status


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["check-config", "seed", "stage", "publish", "promote", "rollback",
                                           "adopt-config", "reconcile"])
    parser.add_argument("version", nargs="?")
    parser.add_argument("--reviewed", type=Path, help="Private YAML with the base and complete expected rules")
    parser.add_argument("--slot", help="Scheduled local check as YYYY-MM-DDTHH:MM")
    parser.add_argument("--prm-data", type=Path, help="Existing PRM data directory for seed")
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "reconcile":
        check_readback_origin()
        with (STATE / ".publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            report = {"started": datetime.now(timezone.utc).isoformat(), "action": "reconcile",
                      "initial_release": current()}
            try:
                private_settled = reconcile_prm(report)
                settled = recover(report)
                if settled is None:
                    live = current()
                    if not live:
                        raise RuntimeError("No current batch to reconcile")
                    verified_assets(RELEASES / live)
                    check_public(RELEASES / live / "public")
                    report.update(status="interrupted" if private_settled else "unchanged",
                                  public_readback_batch=live)
                    if private_settled:
                        raise RuntimeError("PRM write settled; candidate was not published")
                elif report["status"] not in {"published", "rolled-back"}:
                    raise RuntimeError("Publication settled without adopting the candidate")
            except Exception as exc:
                report.setdefault("status", "failed")
                report["detail"] = str(exc)
                raise
            finally:
                finish_report(report)
        return
    try:
        settings = configuration.load(POLICY_DIR)
        if args.action == "check-config":
            configuration.schedule_settings(os.environ)
        if args.action in {"check-config", "publish", "promote", "rollback"}:
            check_readback_origin()
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")
    if args.action == "check-config":
        print("Configuration valid")
        return
    if args.action == "seed":
        if args.prm_data is None or not args.prm_data.is_dir():
            parser.error("seed requires --prm-data pointing to the existing PRM data directory")
        seed(settings.policy, args.prm_data)
        return
    if args.action in ("promote", "rollback") and (not args.version or not VERSION.fullmatch(args.version)):
        parser.error(f"{args.action} requires a version")
    if args.reviewed and args.action != "stage":
        parser.error("--reviewed requires stage")
    if args.slot and (args.action != "publish" or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d", args.slot)):
        parser.error("--slot is only for scheduled publish")
    RELEASES.mkdir(parents=True, exist_ok=True)
    with (STATE / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        report = {"started": datetime.now(timezone.utc).isoformat(), "action": args.action,
                  "initial_release": current()}
        if args.slot:
            report["slot"] = args.slot
            _, zone, _ = configuration.schedule_settings(os.environ)
            slot = datetime.strptime(args.slot, SLOT_FORMAT).replace(tzinfo=zone)
            report["slot_marker"] = slot.astimezone(MARKER_ZONE).strftime(SLOT_FORMAT)
        try:
            check_configuration_version(settings.versions)
            reviewed = yaml.safe_load(args.reviewed.read_bytes()) if args.reviewed else None
            if args.reviewed and not isinstance(reviewed, dict):
                raise ReviewRequired("Invalid reviewed rules document")
            report["status"] = run(args.action, args.version, settings, report, reviewed)
        except Exception as exc:
            report["status"] = "review" if isinstance(exc, ReviewRequired) else "failed"
            report["detail"] = str(exc)
            if (
                args.action == "publish"
                and report["initial_release"]
                and "settled_candidate" not in report
                and report.get("prm_update_status") != "unconfirmed"
                and "prm_job" not in report
                and current() == report["initial_release"]
                and not (STATE / "pending.json").exists()
                and not (STATE / "pending-prm-config.json").exists()
                and transient_network_error(exc)
            ):
                report["retryable"] = True
                raise SystemExit(TEMPORARY_FAILURE) from exc
            raise
        finally:
            if "settled_candidate" not in report:
                finish_report(report)
            print("Rule release:", report.get("status", "interrupted"),
                  report.get("candidate", "-"), "current", report["current_release"], flush=True)


if __name__ == "__main__":
    main()
