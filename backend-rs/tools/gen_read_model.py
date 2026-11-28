"""Run the Python read model over generated change groups and their monitoring sessions, for the Rust read-model test.

Run from backend-rs/ with the Python backend's environment and a MongoDB (Beanie needs one to build its documents;
nothing is written):

    MONGODB_URL=mongodb://localhost:27017 uv run --project ../backend python tools/gen_read_model.py OUT_DIR [GROUPS]

GROUPS (1000 by default) is how many change groups to draw; the committed copy holds fewer, to stay small.

It writes three files:

- ``change_groups.jsonl``: a change group, its monitoring sessions and the site names, as the database returns them
  (relaxed extended JSON), with what ``_summarize`` renders for the list and what ``validated_group`` corrects. The
  sessions are drawn to reach every branch of the zero-evidence repair, the recovery of configuration failures, the
  movement measure, the recovery and confidence grades and every template.
- ``device_impacts.jsonl``: a monitoring session (mostly corrected, some as stored) with lifecycle instants, read by ``impact_from_session`` at a
  fixed instant, live and historical, as the change detail and the site workspace show each device.
- ``datetimes.jsonl``: query text and what Pydantic reads from it as a ``datetime | None`` (the stored instant, and
  how a response writes it and the start of a day-long window ending at it), or the error it reports.
"""

import asyncio
import json
import os
import random
import string
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ["GUARDIAN_ENABLED"] = "false"

from beanie import PydanticObjectId, init_beanie  # noqa: E402
from bson import json_util  # noqa: E402
from bson.json_util import RELAXED_JSON_OPTIONS  # noqa: E402
from pydantic import TypeAdapter, ValidationError  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402

from mist_config_guardian_backend.models.monitoring import (  # noqa: E402
    ImpactSeverity,
    MonitoringIncident,
    MonitoringSession,
    MonitoringTimelineEvent,
    RelevancePlan,
    SleObservation,
)
from mist_config_guardian_backend.models.telemetry import DeviceStateFinding  # noqa: E402
from mist_config_guardian_backend.models.webhook import (  # noqa: E402
    AffectedDevice,
    AuditChangeGroup,
    ChangedObjectRef,
    ChangeEvidence,
)
from mist_config_guardian_backend.services.change_groups import _summarize, validated_group  # noqa: E402
from mist_config_guardian_backend.services.device_impact_projection import impact_from_session  # noqa: E402
from mist_config_guardian_backend.services.impact_analysis import assess_impact  # noqa: E402
from mist_config_guardian_backend.services.impact_evidence import legacy_assessment  # noqa: E402
from mist_config_guardian_backend.snapshots.registry import ORG_OBJECTS, SITE_OBJECTS  # noqa: E402

rnd = random.Random(20261130)
# Lifecycles draw from their own stream, so adding them leaves the other files as they were.
life = random.Random(20261201)
EPOCH = datetime(2026, 11, 20, 8, 0, tzinfo=UTC)
METRICS = ["time-to-connect", "successful_connect", "coverage", "roaming", "throughput", "capacity", "ap-health"]
SITES = ["site-a", "site-b", "site-c", "site-d"]
NAMES = {"site-a": "Seattle-DC", "site-b": "Paris HQ", "site-c": ""}
FAILURES = ["AP_CONFIG_FAILED", "SW_CONFIG_FAILED", "GW_CONFIG_FAILED"]
OTHER_EVENTS = ["AP_RESTARTED", "SW_DISCONNECTED", "GW_TUNNEL_DOWN", "AP_CONFIGURED", "SW_CONFIGURED", "GW_CONFIGURED"]
EDGES = [-25.0, -25.01, -24.99, -10.0, -10.01, -9.99, -10.5, -5.0, -5.01, -4.99, -0.5, 0.0, 0.5, -37.5, -2.5, -3.5]
FINDING_KINDS = ["radio", "port", "bgp", "tunnel", "client"]
SEVERITIES = list(ImpactSeverity)
VIEWER = "Admin@Example.com"
FIELDS = ["rf_template_id", "rftemplate_id", "sitegroup_ids", "site_ids", "psk", "auth_servers_timeout", "vlan_id",
          "gatewaytemplate_id", "networktemplate_id", "wlan.vlan_id", "port_usages.trunk.vlan_id", "name", "notes",
          "address", "latlng", "ssid", "radio_config.band_24", "a.psk.b"]
# Sorted: a set of strings iterates in a different order in every process.
OBJECT_TYPES = [*sorted({d.key for d in (*ORG_OBJECTS, *SITE_OBJECTS)}), "custom_thing", "x", "webhooks", "assets",
                "zones"]
MESSAGES = [None, "", "Update WLAN \"corp\"", "Add Webhook \"x\"", "Update Asset Filter \"tags\"", "something else",
            "Update Site Settings"]


def at(minutes):
    return EPOCH + timedelta(minutes=minutes)


def oid():
    return PydanticObjectId("%024x" % rnd.getrandbits(96))


def percent():
    return rnd.choice([0, 0.0, 100.0, 99.99, 50.5, 12.345, 0.004, round(rnd.uniform(0, 100), rnd.choice([0, 1, 2, 4]))])


def clean_observation(scope, scope_id, metrics):
    """Every metric measured over sampled traffic, nothing failed: the evidence a confident comparison rests on."""
    return SleObservation(captured_at=at(rnd.randint(0, 600)), scope=scope, scope_id=scope_id,
                          values={name: round(rnd.uniform(60, 100), 2) for name in metrics},
                          sample_counts={name: rnd.choice([1, 40, 300]) for name in metrics})


def observation(scope, scope_id, metrics):
    if CLEAN:
        return clean_observation(scope, scope_id, metrics)
    values, counts, states, errors, metric_errors = {}, {}, {}, [], {}
    no_data, requested = [], []
    for name in metrics:
        roll = rnd.random()
        if roll < 0.6:
            values[name] = percent()
        if rnd.random() < 0.6:
            counts[name] = rnd.choice([0, 0.0, 1, 12.0, 300])
        if rnd.random() < 0.1:
            no_data.append(name)
        if rnd.random() < 0.15:
            states[name] = rnd.choice(["measured", "no_data", "missing", "error", "unsupported", "disabled", "pending"])
        if rnd.random() < 0.1:
            requested.append(name)
        if rnd.random() < 0.07:
            metric_errors[name] = rnd.choice(["timeout", f"{name}: 502", "rate limited"])
        if rnd.random() < 0.07:
            errors.append(f"{name}: upstream {rnd.randint(400, 599)}")
    if rnd.random() < 0.15:
        errors.append(rnd.choice(["metric discovery: failed", "general failure", "has space: x", ": empty name",
                                  "coverage: duplicate", "timeout"]))
    if errors and rnd.random() < 0.2:
        errors.append(errors[0])
    return SleObservation(
        captured_at=at(rnd.randint(0, 600)),
        scope=scope,
        scope_id=scope_id,
        values=values,
        sample_counts=counts,
        no_data=no_data,
        errors=errors,
        requested_metrics=requested,
        metric_errors=metric_errors,
        metric_states=states,
    )


def plan():
    if rnd.random() < 0.45:
        return RelevancePlan.legacy_all()
    return RelevancePlan(
        mode="selected",
        metrics=rnd.sample(METRICS, rnd.randint(0, 4)),
        incident_types=rnd.sample(FAILURES + OTHER_EVENTS[:3], rnd.randint(0, 3)),
        finding_kinds=rnd.sample(FINDING_KINDS, rnd.randint(0, 2)),
    )


CLEAN = False


def session(site):
    global CLEAN  # noqa: PLW0603 - one session's observations are drawn the same way
    CLEAN = rnd.random() < 0.3
    scope = rnd.choice(["site", "device"])
    device_mac = "".join(rnd.choice("0123456789abcdef") for _ in range(12))
    scope_id = rnd.choice([None, "", site if scope == "site" else device_mac, "other-scope"])
    metrics = rnd.sample(METRICS, rnd.randint(1, 5))
    baseline = observation(scope, scope_id, metrics) if rnd.random() < 0.85 else None
    observations = []
    for _ in range(rnd.choice([0, 1, 1, 2, 3, 5, 6, 7])):
        other_scope = scope if rnd.random() < 0.9 else ("device" if scope == "site" else "site")
        other_id = scope_id if rnd.random() < 0.9 else "moved"
        sample = observation(other_scope, other_id, metrics if rnd.random() < 0.8 else METRICS[:3])
        if baseline is not None:
            # Movements on either side of every band edge, so each threshold decides something.
            for name, value in baseline.values.items():
                if name in sample.values and rnd.random() < 0.5:
                    sample.values[name] = round(value + rnd.choice(EDGES), 2)
        observations.append(sample)
    incidents, timeline = [], []
    for _ in range(rnd.choice([0, 0, 1, 2, 3])):
        event_type = rnd.choice(FAILURES + OTHER_EVENTS[:3])
        incidents.append(MonitoringIncident(event_type=event_type, occurred_at=at(rnd.randint(0, 300)),
                                            severity=rnd.choice(SEVERITIES), resolved=rnd.random() < 0.3))
    for index in range(rnd.choice([0, 1, 2, 4])):
        event_type = rnd.choice(FAILURES + OTHER_EVENTS)
        moment = at(rnd.randint(0, 400))
        timeline.append(MonitoringTimelineEvent(key=f"k{index}", event_type=event_type, occurred_at=moment,
                                                received_at=moment))
    if incidents and rnd.random() < 0.5:
        # A ledger with exactly the incidents' failures, then a later success, so recovery pairs them.
        failures = [i for i in incidents if i.event_type in FAILURES]
        timeline = [MonitoringTimelineEvent(key=f"f{n}", event_type=i.event_type, occurred_at=at(n * 3),
                                            received_at=at(n * 3)) for n, i in enumerate(failures)]
        for i in failures:
            if rnd.random() < 0.8:
                moment = at(rnd.randint(-5, 200))
                timeline.append(MonitoringTimelineEvent(key=f"s{len(timeline)}",
                                                        event_type=i.event_type.replace("_FAILED", "URED"),
                                                        occurred_at=moment, received_at=moment))
    findings = [
        DeviceStateFinding(kind=rnd.choice(FINDING_KINDS), subject="eth0", severity=rnd.choice(["warning", "critical",
                           "info"]), before="up", after="down", detail=f"finding {n}")
        for n in range(rnd.choice([0, 0, 0, 1, 2]))
    ]
    relevance = plan()
    stored = MonitoringSession(
        id=oid(),
        created_at=at(0),
        updated_at=at(10),
        organization_id=ORG,
        site_id=site,
        device_mac=device_mac,
        device_type=rnd.choice(["ap", "switch", "gateway"]),
        status=rnd.choice(["awaiting_config", "monitoring", "completed", "completed", "failed"]),
        baseline=baseline,
        observations=observations,
        incidents=incidents,
        timeline=timeline,
        device_findings=findings,
        relevance_plan=relevance,
        impact_severity=rnd.choice(SEVERITIES),
        peak_impact_severity=rnd.choice(SEVERITIES),
        degraded_metrics=rnd.sample(METRICS, rnd.choice([0, 0, 1, 2])),
        deterministic_summary=rnd.choice([None, "stored summary"]),
    )
    roll = rnd.random()
    latest = observations[-1] if observations else None
    if roll < 0.35:
        stored.assessment = assess_impact(baseline, latest, incidents, relevance_plan=relevance,
                                          device_findings=findings)
    elif roll < 0.5:
        # A cached verdict computed before the evidence it rests on was replaced.
        stale = observation(scope, scope_id, metrics)
        stored.assessment = assess_impact(baseline, stale, incidents, relevance_plan=relevance)
    elif roll < 0.6:
        stored.assessment = legacy_assessment(baseline, latest, rnd.choice(SEVERITIES), rnd.choice([None, "", "old"]),
                                              incident_types=tuple(i.event_type for i in incidents[:1]))
    return stored


def changed_object():
    event = rnd.choice(["initial", "created", "updated", "updated", "updated", "deleted", "restored"])
    object_type = rnd.choice(OBJECT_TYPES)
    fields = rnd.sample(FIELDS, rnd.choice([0, 1, 1, 2, 3]))
    if object_type in ("devices", "sites") and rnd.random() < 0.5:
        fields = rnd.sample(["name", "notes"], rnd.randint(1, 2))
    return ChangedObjectRef(
        logical_object_id=oid(),
        object_type=object_type,
        object_name=rnd.choice(["corp", "Guest {label}", "AP-12", "日本", "", "x{name}y"]),
        scope=rnd.choice(["org", "site"]),
        site_mist_id=rnd.choice([None, *SITES]),
        event=event,
        changed_fields=fields,
    )


def group(sessions):
    devices = [
        AffectedDevice(device_mac=s.device_mac, device_name="d", device_type=rnd.choice(["ap", "switch", "gateway",
                       "", "other"]) if rnd.random() < 0.3 else s.device_type.value, site_mist_id=s.site_id)
        for s in sessions if rnd.random() < 0.8
    ]
    for _ in range(rnd.choice([0, 0, 1])):
        devices.append(AffectedDevice(device_mac="aa", device_type=rnd.choice(["ap", ""]),
                                      site_mist_id=rnd.choice(["", *SITES])))
    ids = [s.id for s in sessions]
    if rnd.random() < 0.1:
        ids.append(oid())
    return AuditChangeGroup(
        id=oid(),
        created_at=at(-10),
        updated_at=at(5),
        organization_id=ORG,
        audit_id=f"audit-{rnd.getrandbits(32):08x}",
        actor=rnd.choice([None, "", "admin", " ADMIN ", "admin@example.com", "someone"]),
        message=rnd.choice(MESSAGES),
        source=rnd.choice(["webhook", "reconcile", "restore", "snapshot"]),
        occurred_at=rnd.choice([None, at(-1), at(-1) + timedelta(milliseconds=123)]),
        affected_site_ids=sorted(rnd.sample(SITES, rnd.randint(0, 3))),
        changed_objects=[changed_object() for _ in range(rnd.choice([0, 1, 1, 2, 3]))],
        affected_devices=devices,
        monitoring_session_ids=ids,
        impact_severity=rnd.choice(SEVERITIES),
        recovery_state=rnd.choice(["not_applicable", "monitoring", "recovered", "unrecovered", "completed"]),
        baseline_confidence=rnd.choice(["high", "medium", "low", "none"]),
        deterministic_assessment=rnd.choice([None, "stored assessment"]),
        evidence=[ChangeEvidence(label="stored", severity="warning")] if rnd.random() < 0.5 else [],
        degraded_metrics=rnd.sample(METRICS, rnd.choice([0, 1, 2])),
        summary=rnd.choice([None, "", "stored summary"]),
    )


def stored(document):
    return json.loads(json_util.dumps(document.model_dump(mode="python", by_alias=True), json_options=RELAXED_JSON_OPTIONS))


GROUP_FIELDS = ["impact_severity", "recovery_state", "baseline_confidence", "degraded_metrics",
                "deterministic_assessment", "summary", "evidence"]
SESSION_FIELDS = ["impact_severity", "peak_impact_severity", "degraded_metrics", "deterministic_summary", "assessment",
                  "incidents"]


def picked(document, fields):
    dumped = stored(document)
    picked = {field: dumped.get(field) for field in fields}
    if picked.get("assessment"):
        picked["assessment"].pop("evaluated_at", None)
    return picked


def tied(pairs):
    """Sessions whose comparisons tie: equal drops at different scopes, or one scope measured twice."""
    sessions = []
    for scope_id, before, after in pairs:
        sample = lambda value: SleObservation(captured_at=at(5), scope="site", scope_id=scope_id,  # noqa: E731
                                              values={"coverage": value}, sample_counts={"coverage": 50})
        sessions.append(MonitoringSession(
            id=oid(), created_at=at(0), updated_at=at(10), organization_id=ORG, site_id=scope_id,
            device_mac="".join(rnd.choice("0123456789abcdef") for _ in range(12)), device_type="ap",
            status="completed", baseline=sample(before), observations=[sample(after)],
            impact_severity="warning", peak_impact_severity="warning", degraded_metrics=["coverage"]))
    return sessions


TIES = [
    [("site-b", 90.0, 80.0), ("site-a", 85.0, 75.0)],
    [("site-a", 90.0, 80.0), ("site-a", 80.0, 70.0)],
    [("site-c", 70.0, 60.0), ("site-a", 90.0, 80.0), ("site-b", 95.0, 85.0)],
    [("site-b", 90.0, 80.0), ("site-b", 60.0, 50.0), ("site-a", 99.0, 89.0)],
]


CHECKED = []


def change_group_rows(count):
    rows = []
    draws = [[session(rnd.choice(SITES)) for _ in range(rnd.choice([0, 1, 1, 2, 3, 4]))] for _ in range(count)]
    for sessions in [tied(pairs) for pairs in TIES] + draws:
        source = group(sessions)
        historical = rnd.random() < 0.12
        names = {k: v for k, v in NAMES.items() if v}
        summary = _summarize(source, sessions, names, VIEWER, historical=historical)
        clean, checked = validated_group(source, sessions, names)
        CHECKED.extend(zip(sessions, checked))
        rows.append({
            "group": stored(source),
            "sessions": [stored(s) for s in sessions],
            "names": names,
            "viewer": VIEWER,
            "historical": historical,
            "summary": summary.model_dump(mode="json", by_alias=True),
            "validated_group": picked(clean, GROUP_FIELDS),
            "validated_sessions": [picked(s, SESSION_FIELDS) for s in checked],
        })
    return rows


def millis(moment):
    return (moment - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(milliseconds=1)


def maybe_at(low, high, chance=0.7):
    return at(life.randint(low, high)) + timedelta(milliseconds=life.choice([0, 0, 250])) if life.random() < chance else None


def lifecycle(session):
    """A corrected session given the instants its lifecycle reached, some of them after the instant it is read at."""
    session = session.model_copy(deep=True)
    session.config_applied_at = maybe_at(-10, 500)
    session.monitoring_started_at = maybe_at(-10, 500)
    session.monitoring_ends_at = maybe_at(-10, 900)
    session.completed_at = maybe_at(0, 800, 0.5)
    session.change_triggered_at = maybe_at(-20, 300)
    if life.random() < 0.15:
        # Progress exactly half way between two percentages (12.5, 37.5): Python rounds it to the even one.
        start = life.randint(0, 300)
        session.monitoring_started_at, session.monitoring_ends_at = at(start), at(start + 8)
        session.completed_at = at(start + life.choice([1, 3]))
    session.device_name = life.choice(["", "AP-Lobby"])
    if life.random() < 0.3:
        session.device_mac = ":".join(session.device_mac[i:i + 2] for i in range(0, 12, 2)).upper()
    session.audit_ids = [f"audit-{n}" for n in range(life.choice([0, 1, 1, 2]))]
    if session.assessment is not None:
        session.assessment.evaluated_at = at(life.randint(0, 800))
    for event in session.timeline:
        if life.random() < 0.2:
            event.received_at = event.occurred_at + timedelta(minutes=life.randint(1, 400))
        if life.random() < 0.1:
            event.key = ""
    if life.random() < 0.25:
        moment = at(life.randint(0, 600))
        session.timeline.append(MonitoringTimelineEvent(key="r", event_type=life.choice(["AP_CONFIG_REVERTED",
                                "SW_CONFIG_REVERTED", "AP_CONFIG_REVERT"]), occurred_at=moment, received_at=moment))
    return session


def device_impact_rows():
    rows = []
    for raw, checked in CHECKED:
        # Mostly as the detail reads them, corrected; some as stored, so a failure a success closed is reassessed.
        session = lifecycle(checked if life.random() < 0.7 else raw)
        snapshots = [at(life.randint(-5, 700)) for _ in range(life.choice([0, 1, 2, 3]))]
        end = at(life.choice([life.randint(0, 700), life.randint(0, 700), 100000])) + timedelta(
            milliseconds=life.choice([0, 500]))
        historical = life.random() < 0.2
        row = session.model_dump(by_alias=True)
        row["snapshot_times"] = snapshots
        impact = impact_from_session(row, end, historical=historical)
        rows.append({
            "session": stored(session),
            "snapshot_times": [millis(moment) for moment in snapshots],
            "end": millis(end),
            "historical": historical,
            "impact": impact.model_dump(mode="json"),
        })
    return rows


def datetime_texts():
    fixed = ["2026-11-28", "2026-11-28T10:00:00", "2026-11-28T10:00:00Z", "2026-11-28T10:00:00+02:00",
             "2026-11-28t10:00:00z", "2026-11-28 10:00", "2026-11-28_10:00", "2026-11-28T10:00:00.123456789Z",
             "2026-11-28T10:00:00,5Z", "2026-11-28T10:00:00+0200", "2026-11-28T10:00:00-23:59", "2026-11-28T10",
             "2026-11-28T24:00:00", "2026-02-29", "2024-02-29T00:00:00Z", "2026-13-01", "2026-00-10", "0000-01-01",
             "9999-12-31T23:59:59.999999Z", "1764320000", "1764320000000", "1764320000.5", "-1", "0", "1e9",
             "abc", "", " ", "now", "2026-11-28T10:00:00Zjunk", "20261128", "2026/11/28", "2026-11-28T10:00:60",
             "2026-11-28T10:61", "+2026-11-28", "2026-1-2", "99999999999999999999", "1764320000123456",
             "2026-11-28T10:00:00.", "2026-11-28T10:00:00+25:00", "2026-11-28T10:00:00+02", "1764320000.0000001",
             "-1764320000", "2026-11-28T10:00:00 +02:00"]
    texts = list(fixed)
    alphabet = "0123456789-:T Z.+_ezt,"
    for _ in range(1500):
        base = rnd.choice(fixed)
        chars = list(base)
        for _ in range(rnd.randint(1, 3)):
            op = rnd.random()
            position = rnd.randint(0, len(chars))
            if op < 0.4 and chars:
                chars[min(position, len(chars) - 1)] = rnd.choice(alphabet)
            elif op < 0.7:
                chars.insert(position, rnd.choice(alphabet))
            elif chars:
                del chars[min(position, len(chars) - 1)]
        texts.append("".join(chars))
    for _ in range(300):
        texts.append(str(rnd.choice([rnd.randint(-10**12, 10**13), rnd.uniform(-1e10, 1e13)])))
    texts.extend("".join(rnd.choice(string.printable) for _ in range(rnd.randint(0, 25))) for _ in range(200))
    # Offsets a response writes back: zero either way, half hours, and a fraction beside them.
    texts.extend(["2026-11-28T10:00:00+00:00", "2026-11-28T10:00:00-00:00", "2026-11-28T10:00:00.5+01:30",
                  "2026-11-28T00:30:00+05:45", "0001-01-01T00:00:00Z", "0001-01-02T00:00:00+01:00"])
    return texts


def datetime_rows():
    adapter = TypeAdapter(datetime | None)
    rows = []
    for text in datetime_texts():
        try:
            value = adapter.validate_python(text)
        except ValidationError as error:
            detail = error.errors()[0]
            rows.append({"text": text, "type": detail["type"], "msg": detail["msg"], "ctx": detail.get("ctx")})
            continue
        aware = value.replace(tzinfo=UTC) if value.tzinfo is None else value
        # PyMongo keeps milliseconds, truncating toward the past.
        millis = (aware - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(milliseconds=1)
        # As a response echoes it (`as_of`), and the start of a day-long window ending at it, in its own offset.
        try:
            start = adapter.dump_python(aware - timedelta(hours=24), mode="json")
        except OverflowError:
            start = None
        rows.append({"text": text, "millis": millis, "iso": adapter.dump_python(aware, mode="json"), "start": start})
    return rows


def write(path, rows):
    # Keys keep their order: the stored documents' maps are read in it, as the database returns them.
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")


async def main(out, groups):
    client = AsyncMongoClient(os.environ.get("MONGODB_URL", "mongodb://localhost:27017"))
    await init_beanie(database=client["guardian_read_model_unused"], document_models=[AuditChangeGroup,
                      MonitoringSession], skip_indexes=True)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    write(out / "change_groups.jsonl", change_group_rows(groups))
    write(out / "device_impacts.jsonl", device_impact_rows())
    write(out / "datetimes.jsonl", datetime_rows())


ORG = PydanticObjectId("65a1f00000000000000000a1")

if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1000))
