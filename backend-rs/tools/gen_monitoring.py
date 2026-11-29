"""Run Python's device-event monitoring over generated scenarios and write the sessions it recorded, for the Rust test.

Run from backend-rs/ with the Python backend's environment and a MongoDB it may write to:

    MONGODB_URL=mongodb://localhost:27017 uv run --project ../backend python tools/gen_monitoring.py OUT_DIR

Each scenario is a sequence of device-event receipts, stored with fixed creation times, that the real
`MonitoringEventService.handle` applies one by one while a fake Mist answers its SLE and device stats reads. Some
receipts are handled twice. After the last one, every monitoring session is dumped as stored, field by field:
receipt identifiers become labels, and an instant taken from the clock (rather than from an event or a receipt) is
written as minutes from its session's `monitoring_started_at`, so the Rust test, which replays the same receipts
against the same answers, must dump the same thing. The requests made are compared as a sorted list, because the
reads of one capture run concurrently.
"""

import asyncio
import json
import os
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

TEST_KEY = "golden-test-key-not-a-secret"
os.environ["CREDENTIAL_ENCRYPTION_KEY"] = TEST_KEY
os.environ["GUARDIAN_ENABLED"] = "false"

import httpx  # noqa: E402
from beanie import init_beanie  # noqa: E402
from bson import ObjectId  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402

from mist_config_guardian_backend.config import get_settings  # noqa: E402
from mist_config_guardian_backend.models import document_models  # noqa: E402
from mist_config_guardian_backend.models.monitoring import MonitoringSession  # noqa: E402
from mist_config_guardian_backend.models.organization import Organization, OrganizationStatus  # noqa: E402
from mist_config_guardian_backend.models.webhook import WebhookReceipt  # noqa: E402
from mist_config_guardian_backend.security.credentials import CredentialVault  # noqa: E402
from mist_config_guardian_backend.services.monitoring import MonitoringEventService  # noqa: E402

rnd = random.Random(20261130)
vault = CredentialVault(get_settings())

ORG = "8a3e5f2c-1b2d-4c3e-9f40-0000000000bb"
TOKEN = "monitoring-token-not-a-secret"
SITES = ["5f1c0b2e-7a3d-4e5f-8a6b-000000000001", "5f1c0b2e-7a3d-4e5f-8a6b-000000000002"]
MACS = ["5c5b35abcdef", "5c5b35000002"]
BASE = datetime(2025, 6, 1, 12, 0, tzinfo=UTC)
FAMILY = {"AP": "ap", "SW": "switch", "GW": "gateway"}
METRICS = {
    "ap": ["time-to-connect", "failed-to-connect", "successful-connect", "throughput", "roaming", "capacity",
           "coverage", "ap-availability", "ap-health"],
    "switch": ["switch-bandwidth", "switch-throughput", "switch-health", "switch-stc", "switch-stc-new"],
    "gateway": ["gateway-health", "wan-link-health", "gateway-bandwidth", "application-health"],
}
EVENTS = [
    "AP_CONFIG_CHANGED_BY_USER", "AP_CONFIG_CHANGED_BY_RRM", "SW_CONFIG_CHANGED_BY_USER", "GW_CONFIG_CHANGED_BY_USER",
    "AP_CONFIGURED", "SW_CONFIGURED", "GW_CONFIGURED",
    "AP_CONFIG_FAILED", "SW_CONFIG_FAILED", "GW_CONFIG_FAILED",
    "AP_DISCONNECTED", "SW_DISCONNECTED", "GW_TUNNEL_DOWN", "SW_BGP_NEIGHBOR_DOWN", "GW_VPN_PATH_DOWN",
    "GW_CONFIG_REVERTED", "SW_CONFIG_REVERTED",
    "AP_CONNECTED", "SW_CONNECTED", "GW_TUNNEL_UP", "SW_BGP_NEIGHBOR_UP", "GW_VPN_PATH_UP",
    "AP_CONFIG_UPDATED", "SW_RESTARTED", "AP_RESTARTED",
]


def device_uuid(mac):
    return f"00000000-0000-0000-1000-{mac}"


def sle_samples():
    buckets = rnd.randint(0, 6)
    total, degraded = [], []
    for _ in range(buckets):
        r = rnd.random()
        if r < 0.2:
            total.append(None)
            degraded.append(None)
        elif r < 0.3:
            total.append(0)
            degraded.append(rnd.choice([0, None]))
        else:
            t = rnd.choice([10, 100, 250, 3])
            total.append(t)
            degraded.append(rnd.randint(0, t))
    return {"sle": {"samples": {"total": total, "degraded": degraded}}}


def routes():
    """What the fake Mist answers for each device, family and site: some reads fail, some answer badly."""
    table = {}
    for mac in MACS:
        for family, metrics in METRICS.items():
            root = f"/api/v1/sites/{{site}}/sle/{family}/{device_uuid(mac)}"
            r = rnd.random()
            if r < 0.1:
                continue
            if r < 0.15:
                table[f"{root}/metrics"] = {"status": 403, "body": {"private": "x"}}
                continue
            chosen = rnd.sample(metrics, rnd.randint(0, len(metrics)))
            spelled = [m.replace("-", "_") if rnd.random() < 0.3 else m for m in chosen]
            table[f"{root}/metrics"] = {"status": 200, "body": {"supported": spelled, "enabled": spelled}}
            for spelling in spelled:
                r = rnd.random()
                if r < 0.1:
                    answer = {"status": 404, "body": {}}
                elif r < 0.15:
                    answer = {"status": 200, "body": {"unexpected": True}}
                else:
                    answer = {"status": 200, "body": sle_samples()}
                table[f"{root}/metric/{spelling}/summary-trend"] = answer
        stats = f"/api/v1/sites/{{site}}/stats/devices/{device_uuid(mac)}"
        if rnd.random() < 0.85:
            record = {"mac": mac, "status": rnd.choice(["connected", "disconnected"]), "uptime": rnd.randint(0, 10**6),
                      "num_clients": rnd.randint(0, 40), "cpu_util": rnd.choice([3, 12.5]), "secret": "private",
                      "cpu_stat": {"usage": rnd.randint(0, 100), "idle": 4.5},
                      "radio_stat": {"band_24": {"channel": 6, "util_all": rnd.randint(0, 90), "power": 17},
                                     "band_5": {"channel": 36, "num_clients": rnd.randint(0, 20)}},
                      "tunnels": [{"tunnel_name": "t1", "up": rnd.choice([True, False])}],
                      "vpn_peers": [{"peer_mac": "aa", "up": True, "latency": 12}]}
            table[stats] = {"status": 200, "body": record}
        elif rnd.random() < 0.5:
            table[stats] = {"status": 500, "body": {}}
        table[f"{stats}/clients"] = {"status": 200, "body": [{"mac": "c1", "rssi": -60, "ssid": "corp"}]}
        table["/api/v1/sites/{site}/wlans/derived"] = {"status": 200, "body": [{"id": "w1", "ssid": "corp",
                                                                                   "enabled": True}]}
        for search in ("stats/ports/search", "stats/bgp_peers/search", "stats/ospf_peers/search",
                       "wired_clients/search"):
            if rnd.random() < 0.8:
                identity = {"stats/ports/search": "port_id", "stats/bgp_peers/search": "neighbor",
                            "stats/ospf_peers/search": "peer_ip", "wired_clients/search": "mac"}[search]
                table[f"/api/v1/sites/{{site}}/{search}"] = {
                    "status": 200, "body": {"results": [{identity: "x1", "up": True}], "total": 1}}
    return {path.replace("{site}", site): answer for path, answer in table.items() for site in SITES}


RECOVERIES = {
    "AP_DISCONNECTED": "AP_CONNECTED", "SW_DISCONNECTED": "SW_CONNECTED", "GW_TUNNEL_DOWN": "GW_TUNNEL_UP",
    "SW_BGP_NEIGHBOR_DOWN": "SW_BGP_NEIGHBOR_UP", "GW_VPN_PATH_DOWN": "GW_VPN_PATH_UP",
    # A failed deployment answered by a later successful one.
    "AP_CONFIG_FAILED": "AP_CONFIGURED", "SW_CONFIG_FAILED": "SW_CONFIGURED", "GW_CONFIG_FAILED": "GW_CONFIGURED",
}


def payload(created, event_type=None, mac=None):
    event_type = event_type or rnd.choice(EVENTS)
    mac = mac or rnd.choice(MACS)
    event = {}
    type_key = rnd.choice(["type", "type", "event_type"])
    event[type_key] = event_type
    shown = rnd.choice([mac, mac.upper(), ":".join(mac[i:i + 2] for i in range(0, 12, 2)), mac])
    mac_key = rnd.choice(["mac", "mac", "device_mac", "ap_mac"])
    event[mac_key] = shown
    if rnd.random() < 0.95:
        event["site_id"] = rnd.choice(SITES)
    if rnd.random() < 0.05:
        event[type_key] = ""
    r = rnd.random()
    if r < 0.3:
        event["timestamp"] = (created - timedelta(minutes=rnd.randint(0, 30))).timestamp()
    elif r < 0.4:
        event["timestamp"] = (created - timedelta(seconds=rnd.choice([1.5, 0.0005, 86_400, 86_401]))).timestamp()
    elif r < 0.45:
        event["timestamp"] = (created + timedelta(seconds=rnd.choice([30, 60, 61]))).timestamp()
    elif r < 0.5:
        event["time"] = int((created - timedelta(minutes=3)).timestamp())
    elif r < 0.55:
        event["timestamp"] = rnd.choice([None, True, "1700000000"])
        event["time"] = int((created - timedelta(minutes=2)).timestamp())
    name = rnd.random()
    if name < 0.3:
        event["device_name"] = rnd.choice(["AP 1", ""])
    elif name < 0.4:
        event["ap"] = "Lobby"
    elif name < 0.5:
        event["switch_name"] = "Core"
    elif name < 0.6:
        event["device_name"], event["ap"] = "", "Lobby"
    return event


def scenario():
    steps = []
    clock = BASE
    # Open incidents, so that recoveries often answer one: (event type, MAC).
    incidents = []
    # Recoveries delivered before their outage: (outage type, MAC, recovery time).
    late = []
    for _ in range(rnd.randint(3, 14)):
        r = rnd.random()
        if r < 0.15 and steps:
            steps.append({"again": rnd.randrange(len([s for s in steps if "receipt" in s]))})
            continue
        clock += timedelta(seconds=rnd.choice([1, 30, 120, 600]))
        receipt = {
            "topic": "device-events" if rnd.random() < 0.93 else "audits",
            "audit_id": rnd.choice([None, "", "aud-1", "aud-2", "aud-3"]),
            "created_at_ms": round(clock.timestamp() * 1000),
            "payload": None,
        }
        at = None
        if not steps and rnd.random() < 0.5:
            event_type, mac = rnd.choice(EVENTS[:4]), rnd.choice(MACS)
        elif late and rnd.random() < 0.5:
            # An outage whose recovery was delivered first: its event time comes before the recovery's.
            event_type, mac, recovered = late.pop(rnd.randrange(len(late)))
            at = recovered - timedelta(minutes=2)
        elif incidents and rnd.random() < 0.4:
            event_type, mac = incidents.pop(rnd.randrange(len(incidents)))
            event_type = RECOVERIES[event_type]
        elif rnd.random() < 0.15:
            down = rnd.choice(sorted(RECOVERIES))
            event_type, mac, at = RECOVERIES[down], rnd.choice(MACS), clock
            late.append((down, mac, clock))
        else:
            event_type, mac = rnd.choice(EVENTS), rnd.choice(MACS)
        if event_type in RECOVERIES and at is None:
            incidents.append((event_type, mac))
        receipt["payload"] = payload(clock, event_type, mac)
        if at is not None:
            receipt["payload"].pop("time", None)
            receipt["payload"]["timestamp"] = at.timestamp()
        steps.append({"receipt": receipt})
    return {"routes": routes(), "steps": steps}


class FakeMist:
    def __init__(self):
        self.routes, self.log = {}, []

    def handle(self, request):
        path = request.url.path
        params = list(request.url.params.multi_items())
        if "/sle/" not in path:
            # The stats windows end now, so only their presence is compared.
            params = [(k, "now" if k in ("start", "end") else v) for k, v in params]
        self.log.append(f"{path}?{'&'.join(f'{k}={v}' for k, v in params)}"
                        + ("" if request.headers.get("authorization") == f"Token {TOKEN}" else " unauthorized"))
        spec = self.routes.get(path)
        if spec is None:
            return httpx.Response(404, json={})
        return httpx.Response(spec["status"], json=spec["body"])


def normalize(value, receipts, anchor, recent):
    if isinstance(value, dict):
        return {k: normalize(v, receipts, anchor, recent) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize(v, receipts, anchor, recent) for v in value]
    if isinstance(value, ObjectId):
        return receipts.get(value, "oid")
    if isinstance(value, datetime):
        if value >= recent:
            return f"now{round((value - anchor).total_seconds() / 60):+d}m"
        return round(value.timestamp() * 1000)
    return value


async def run(spec, fake, recent):
    for model in document_models():
        await model.get_pymongo_collection().delete_many({})
    organization = Organization(
        mist_org_id=ORG, name="Monitoring", status=OrganizationStatus.VERIFIED,
        encrypted_service_token=vault.encrypt(TOKEN), service_token_last_four=TOKEN[-4:])
    await organization.insert()
    fake.routes, fake.log = spec["routes"], []
    service = MonitoringEventService(vault)
    receipts, payloads, outcomes = [], [], []
    for step in spec["steps"]:
        if "receipt" in step:
            data = step["receipt"]
            payloads.append(data["payload"])
            receipt = WebhookReceipt(
                organization_id=organization.id, topic=data["topic"], event_id=f"evt-{len(receipts)}",
                audit_id=data["audit_id"], payload_hash=f"hash-{len(receipts)}", encrypted_payload="unused",
                signature_version="v2", created_at=datetime.fromtimestamp(data["created_at_ms"] / 1000, tz=UTC))
            await receipt.insert()
            receipts.append(receipt)
        else:
            receipt = receipts[step["again"]]
        stored = await WebhookReceipt.get(receipt.id)
        try:
            session = await service.handle(stored, payloads[receipts.index(receipt)], organization)
            outcomes.append(None if session is None else {"session": session.id})
        except Exception as error:  # noqa: BLE001
            outcomes.append({"error": f"{type(error).__name__}: {error}"})
    labels = {r.id: f"R{i}" for i, r in enumerate(receipts)}
    raw = await MonitoringSession.get_pymongo_collection().find({}).to_list()
    raw.sort(key=lambda s: labels[s["receipt_ids"][0]] if s["receipt_ids"] else "")
    session_labels = {s["_id"]: f"S{i}" for i, s in enumerate(raw)}
    sessions = []
    for session in raw:
        anchor = session.get("monitoring_started_at") or session["created_at"]
        out = {"fields": list(session)}
        for key, value in session.items():
            if key in ("_id", "organization_id", "created_at", "updated_at"):
                continue
            if key == "change_token":
                value = value is not None
            elif key == "timeline":
                value = [{**item, "key": labels.get(ObjectId(item["key"]), item["key"])} for item in value]
            out[key] = normalize(value, labels, anchor, recent)
        sessions.append(out)
    return {
        "outcomes": [o if o is None or "error" in o else session_labels[o["session"]] for o in outcomes],
        "sessions": sessions,
        "requests": sorted(fake.log),
    }


async def main(out):
    client = AsyncMongoClient(os.environ.get("MONGODB_URL", "mongodb://localhost:27017"), tz_aware=True)
    name = f"guardian_monitoring_py_{os.getpid()}"
    await client.drop_database(name)
    await init_beanie(database=client[name], document_models=document_models())
    fake = FakeMist()

    class FakeMistClient(httpx.AsyncClient):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, transport=httpx.MockTransport(fake.handle), **kwargs)

    httpx.AsyncClient = FakeMistClient
    recent = datetime.now(UTC) - timedelta(days=1)
    rows = []
    try:
        for _ in range(int(os.environ.get("MONITORING_SCENARIOS", "80"))):
            spec = scenario()
            rows.append({**spec, "expected": await run(spec, fake, recent)})
    finally:
        await client.drop_database(name)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "monitoring.jsonl", "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
