"""Doctor, drift, badge and the MCP server: no Docker, no network (fakes and in-memory transports)."""
import asyncio
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx
import pytest

from halflife import doctor

HEALTHY = {"ok": True, "versions": {"orders-db": 2, "orders-cache": 2, "payments-key": 1}, "errors": {}}


def test_drift_lists_services_missing_from_the_inventory_with_the_line_that_fixes_it():
    health = {"storefront": HEALTHY, "worker": HEALTHY, "cron": {"ok": True, "versions": {"orders-db": 2}},
              "gone": ConnectionError("refused")}
    found = {(d["credential"], d["service"]): d["snippet"] for d in doctor.drift_from(health)}
    assert found == {  # both on purpose in the sandbox: inventories drift
        ("orders-db", "cron"): '[credentials.orders-db]\nconsumers_on_record = ["storefront", "worker", "cron"]',
        ("payments-key", "worker"): '[credentials.payments-key]\nconsumers_on_record = ["storefront", "worker"]'}
    on_record = {"ok": True, "versions": {"orders-db": 2, "orders-cache": 2}}  # what the inventory lists for both
    assert doctor.drift_from({"storefront": HEALTHY, "worker": on_record}) == []


def test_service_checks_say_what_is_wrong_and_what_to_do():
    rows = {r["id"]: r for r in doctor._services({
        "storefront": HEALTHY,
        "worker": {"ok": True, "versions": {"orders-db": 2}},  # its config says it also uses orders-cache
        "cron": ConnectionError("connection refused")})}
    assert rows["service:storefront"]["ok"] is True and "orders-db v2" in rows["service:storefront"]["detail"]
    assert rows["service:worker"]["ok"] is False and "orders-cache" in rows["service:worker"]["detail"]
    assert rows["service:cron"]["ok"] is False and rows["service:cron"]["fix"]
    sick = doctor._services({"storefront": {"ok": False, "versions": HEALTHY["versions"], "errors": {"orders-db": "auth rejected"}},
                             "worker": HEALTHY, "cron": {"ok": True, "versions": {"orders-db": 2}}})
    assert sick[0]["ok"] is False and "auth rejected" in sick[0]["detail"]


def _fake_checks(monkeypatch, postgres_ok=True):
    async def engine(name, e):
        return [doctor._r(f"engine:{name}", f"Engine {name} reachable", True, "answers")]

    async def postgres(creds):
        return [doctor._r("rotator:orders-db", "Rotator may manage orders-db", postgres_ok, "x",
                          "" if postgres_ok else "GRANT orders_b TO rotator WITH ADMIN TRUE")]

    async def valkey(creds):
        return [doctor._r("rotator:orders-cache", "Rotator may manage orders-cache", None, "least privilege")]

    async def addresses():
        return [doctor._r("addresses", "Halflife can tell our sessions from an outsider's", True, "3 services")]

    async def healths(http):
        return {"storefront": HEALTHY, "worker": HEALTHY, "cron": {"ok": True, "versions": {"orders-db": 2}}}

    def evidence_key():
        return [doctor._r("evidence-key", "Scanner evidence can be signed", True, "present")]
    for name, fn in (("_engine", engine), ("_postgres", postgres), ("_valkey", valkey), ("_payments", valkey),
                     ("_addresses", addresses),
                     ("healths", healths), ("_evidence_key", evidence_key)):
        monkeypatch.setattr(doctor, name, fn)


def test_doctor_runs_every_check_and_exits_non_zero_only_on_a_failure(monkeypatch, capsys):
    _fake_checks(monkeypatch)
    results = asyncio.run(doctor.run(http=httpx.AsyncClient()))
    ids = [r["id"] for r in results]
    assert ids[0] == "config" and "inventory" in ids and "evidence-key" in ids and "notify" in ids
    assert next(r for r in results if r["id"] == "inventory")["ok"] is None  # cron off the record: a note, not a failure
    assert doctor.main([]) == 0
    _fake_checks(monkeypatch, postgres_ok=False)
    assert doctor.main([]) == 1
    out = capsys.readouterr().out
    assert "✗ Rotator may manage orders-db" in out and "fix: GRANT orders_b TO rotator" in out


def test_a_check_that_hangs_is_a_failed_check_not_a_stuck_doctor(monkeypatch):
    monkeypatch.setattr(doctor, "TIMEOUT", 0.05)

    async def hang():
        await asyncio.sleep(5)
    [r] = asyncio.run(doctor._guard("engine:postgres", "Engine postgres reachable", hang()))
    assert r["ok"] is False and "no answer" in r["detail"]

    async def crash():
        raise OSError("connection refused")
    [r] = asyncio.run(doctor._guard("engine:valkey", "Engine valkey reachable", crash()))
    assert r["ok"] is False and r["detail"] == "OSError: connection refused"


def _app(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from halflife import api, monitor

    monkeypatch.setattr(api, "SANDBOX", tmp_path)
    return TestClient(monitor.create_app({"rt": None}))


def test_api_doctor_and_drift_are_reused_for_15_seconds(tmp_path, monkeypatch):
    calls = []

    async def run(http=None):
        calls.append("doctor")
        return [doctor._r("config", "Config loads", True, "halflife.toml")]

    async def drift(http=None):
        calls.append("drift")
        return [{"credential": "orders-db", "service": "cron", "snippet": "[credentials.orders-db]"}]
    monkeypatch.setattr(doctor, "run", run)
    monkeypatch.setattr(doctor, "drift", drift)
    c = _app(tmp_path, monkeypatch)
    first = c.get("/v1/doctor").json()
    assert first["checks"][0]["ok"] is True and first["checked_at"] > 0
    assert c.get("/v1/doctor").json() == first and calls == ["doctor"]
    assert c.get("/v1/drift").json()[0]["service"] == "cron"
    c.get("/v1/drift")
    assert calls == ["doctor", "drift"]


def test_badge_shows_keys_proven_dead_and_the_median(tmp_path, monkeypatch):
    from halflife import incidents, ledger

    c = _app(tmp_path, monkeypatch)
    empty = c.get("/badge.svg")
    assert empty.headers["content-type"].startswith("image/svg+xml") and "max-age=60" in empty.headers["cache-control"]
    trace = [json.loads(line) for line in (Path(__file__).parent.parent / "traces" / "demo-full-story.jsonl")
             .read_text().splitlines()]
    ledger.add({"id": "INC-001", "filed_at": 1000.0, "proved_dead": True}, incidents.runs(trace)[0], "scheduled",
               tmp_path / "ledger")
    svg = c.get("/badge.svg").text
    root = ET.fromstring(svg)  # well-formed
    assert root.attrib["aria-label"] == "leaks killed: 1 · median 28 s" and "leaks killed" in svg


def test_mcp_tools_reach_the_http_api_and_report_errors_plainly(monkeypatch):
    from mcp import Client

    from halflife import mcp_server

    monkeypatch.setenv("HALFLIFE_API_TOKEN", "t0ken")
    seen = []

    def api(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.raw_path.decode(), request.headers.get("authorization"),
                     request.headers.get("x-halflife-client")))
        answers = {
            "/v1/findings": (202, {"accepted": ["ide-1"]}),
            "/v1/overview": (200, {"incidents": {"total": 2, "breach": 1}}),
            "/v1/session": (200, {"public": False, "can_stop": True}),
            "/v1/ledger": (200, {"summary": {"incidents": 5}, "incidents": []}),
        }
        status, body = answers.get(request.url.path, (404, {"detail": "Not Found"}))
        return httpx.Response(status, json=body)

    async def go():
        async with Client(mcp_server.build(httpx.MockTransport(api))) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            assert tools == {"report_leak", "status", "incidents", "incident", "questions", "answer", "rotate"}
            r = await client.call_tool("report_leak", {"text": "DATABASE_URL=...", "source": "ide-1"})
            assert not r.is_error and "ide-1" in r.content[0].text
            r = await client.call_tool("status", {})
            body = json.loads(r.content[0].text)
            assert body["overview"]["incidents"]["total"] == 2 and body["since_launch"]["incidents"] == 5
            r = await client.call_tool("rotate", {"credential": "../stop"})
            assert r.is_error and "404" in r.content[0].text
    asyncio.run(go())
    assert seen[0] == ("POST", "/v1/findings", "Bearer t0ken", "mcp")
    assert ("POST", "/v1/credentials/..%2Fstop/rotate", "Bearer t0ken", "mcp") in seen  # a name can't change the path


@pytest.mark.parametrize("argv", [[], ["--model"]])
def test_doctor_main_parses_its_flags(monkeypatch, argv):
    asked = []

    async def run(model=False, http=None):
        asked.append(model)
        return [doctor._r("config", "Config loads", True, "ok")]
    monkeypatch.setattr(doctor, "run", run)
    assert doctor.main(argv) == 0 and asked == [argv == ["--model"]]
