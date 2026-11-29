"""Signed event webhooks and the re-check of a dead key. Fast: no Docker, no model, no network."""
import asyncio
import hashlib
import hmac
import json

import httpx

URL = "https://hooks.example.test/halflife?token=do-not-log-me"


def _env(monkeypatch, url=URL, secret="s3cret"):
    monkeypatch.setenv("HALFLIFE_EVENTS_WEBHOOK", url)
    monkeypatch.setenv("HALFLIFE_EVENTS_SECRET", secret)


def _record(type_="incident.filed", seq=7):
    return {"seq": seq, "ts": 1764438331.2, "run": "watch-1", "type": type_, "prev": "0" * 64, "hash": "f" * 64,
            "data": {"incident": "INC-004", "severity": "breach", "credential": "orders-db"}}


# ---------------------------------------------------------------- webhooks
def test_a_receiver_recomputes_the_signature_from_the_raw_body(monkeypatch):
    from halflife import webhooks

    _env(monkeypatch)
    seen = []

    async def flow():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200))) as http:
            return await webhooks.deliver(http, webhooks.body_of(_record()), "incident.filed", "watch-1:7")
    assert asyncio.run(flow()) == (True, 200, "accepted with HTTP 200")
    req = seen[0]
    expected = "sha256=" + hmac.new(b"s3cret", req.content, hashlib.sha256).hexdigest()  # what a receiver computes
    assert hmac.compare_digest(req.headers["x-halflife-signature"], expected)
    assert (req.headers["x-halflife-event"], req.headers["x-halflife-delivery"]) == ("incident.filed", "watch-1:7")
    body = json.loads(req.content)
    assert body == {"id": "watch-1:7", "type": "incident.filed", "ts": 1764438331.2, "data": _record()["data"]}
    assert "hash" not in body and "prev" not in body


def test_a_delivery_is_retried_and_needs_both_settings(monkeypatch):
    from halflife import webhooks

    monkeypatch.setattr(webhooks, "BACKOFF", (0, 0))
    _env(monkeypatch)
    answers = iter([httpx.Response(503), httpx.Response(204)])

    async def flow():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: next(answers))) as http:
            return await webhooks.deliver(http, b"{}", "test", "t:1")
    assert asyncio.run(flow()) == (True, 204, "accepted with HTTP 204")
    monkeypatch.delenv("HALFLIFE_EVENTS_SECRET")
    assert webhooks.configured() is False  # unsigned events are never sent


def test_only_chosen_events_are_forwarded_and_a_full_queue_drops_the_oldest():
    from halflife import webhooks

    async def flow():
        q = webhooks._Newest(maxsize=2)
        for r in [_record("tool.pending", 1), _record("incident.filed", 2), _record("oncall.paged", 3),
                  _record("kill.engaged", 4)]:
            q.put_nowait(r)  # never raises: the audit log must not wait
        return [q.get_nowait()["seq"] for _ in range(q.qsize())]
    assert asyncio.run(flow()) == [3, 4]


def test_a_final_failure_is_in_the_audit_log_without_the_url(tmp_path, monkeypatch):
    from halflife import webhooks
    from halflife.events import EventLog

    monkeypatch.setattr(webhooks, "BACKOFF", (0, 0))
    _env(monkeypatch)
    tries = []

    def down(request):
        tries.append(request)
        raise httpx.ConnectError(f"cannot connect to {request.url}", request=request)

    async def flow():
        log = EventLog("hooks", root=tmp_path)
        async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as http:
            task = webhooks.start(log, http)
            log.emit("tool.pending", tool="read_source")  # not forwarded
            log.emit("incident.filed", incident="INC-004", severity="breach")
            for _ in range(100):
                if "events_webhook.failed" in log.path.read_text():
                    break
                await asyncio.sleep(0.01)
            task.cancel()
        return [json.loads(line) for line in log.path.read_text().splitlines()]
    records = asyncio.run(flow())
    failed = [r for r in records if r["type"] == "events_webhook.failed"]
    assert len(tries) == 3 and len(failed) == 1
    assert failed[0]["data"] == {"event": "incident.filed", "error": "not reachable (ConnectError)"}
    assert "hooks.example.test" not in json.dumps(records) and "do-not-log-me" not in json.dumps(records)


def _api(tmp_path, monkeypatch, public=False, **env):
    from fastapi.testclient import TestClient

    from halflife import api, monitor

    monkeypatch.setattr(api, "SANDBOX", tmp_path)
    for k in ("HALFLIFE_WEBHOOK_SECRET", "HALFLIFE_API_TOKEN", "HALFLIFE_EVENTS_WEBHOOK", "HALFLIFE_EVENTS_SECRET"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return TestClient(monitor.create_app({"rt": None}, leak=(lambda: {}) if public else None))


def test_the_test_event_needs_the_operator_and_never_runs_on_the_public_demo(tmp_path, monkeypatch):
    from halflife import webhooks

    sent = []

    async def fake_deliver(http, body, kind, delivery, tries=3):
        sent.append((json.loads(body), kind, tries))
        return True, 200, "accepted with HTTP 200"
    monkeypatch.setattr(webhooks, "deliver", fake_deliver)
    c = _api(tmp_path, monkeypatch, HALFLIFE_API_TOKEN="op")
    assert c.get("/v1/integrations").json()["events_webhook"] is False
    assert c.post("/v1/integrations/events/test").status_code == 401
    r = c.post("/v1/integrations/events/test", headers={"Authorization": "Bearer op"})
    assert r.status_code == 409 and "HALFLIFE_EVENTS_WEBHOOK" in r.json()["detail"]
    _env(monkeypatch)
    assert c.get("/v1/integrations").json()["events_webhook"] is True and URL not in c.get("/v1/integrations").text
    r = c.post("/v1/integrations/events/test", headers={"Authorization": "Bearer op"})
    assert r.json() == {"delivered": True, "status": 200, "detail": "accepted with HTTP 200"}
    assert sent[0][1:] == ("test", 1) and sent[0][0]["type"] == "test"  # one try, while the operator waits
    pub = _api(tmp_path, monkeypatch, public=True, HALFLIFE_API_TOKEN="op")
    _env(monkeypatch)
    assert pub.post("/v1/integrations/events/test", headers={"Authorization": "Bearer op"}).status_code == 403
    assert len(sent) == 1


# ---------------------------------------------------------------- re-check of a dead key
def _run(ts=1000.0):
    return [{"seq": 40, "ts": ts, "type": "tool.done", "data": {"tool": "revoke", "result": {
                "revoked": True, "key": "orders-db@v1", "proved_dead": True}}},
            {"seq": 41, "ts": ts + 2, "type": "tool.done", "data": {"tool": "revoke", "result": {"revoked": False}}},
            {"seq": 42, "ts": ts + 5, "type": "incident.filed", "data": {"incident": "INC-002", "credential": "orders-db"}}]


def test_every_revoke_in_a_run_gets_a_recheck_that_survives_the_state_file(monkeypatch):
    from halflife import recheck

    monkeypatch.setenv("HALFLIFE_RECHECK_S", "600")
    planned = recheck.planned(_run())
    assert planned == [{"credential": "orders-db", "version": 1, "key": "orders-db@v1", "revoked_at": 1000.0,
                        "due": 1600.0, "incident": "INC-002"}]
    assert json.loads(json.dumps({"rechecks": planned}))["rechecks"] == planned  # how watch.json keeps them


class _Store:
    def __init__(self, revoked=True):
        self.v1 = {"credential": "orders-db", "version": 1, "identity": "orders_a", "password": "pw1", "revoked": revoked}
        self.marks = []

    def read(self, credential, version=None):
        return dict(self.v1) if version in (None, 1) else {"credential": credential, "version": version, "revoked": False}

    def mark_revoked(self, credential, version, **facts):
        self.marks.append((credential, version, sorted(facts)))

    def current_version(self, credential):
        return 2


class _Driver:
    def __init__(self, works):
        self.works, self.tried = works, []

    async def can_login(self, identity, password):
        self.tried.append((identity, password))
        return self.works


def _engine(tmp_path, works=False, revoked=True, health=None):
    from halflife.events import EventLog

    class E:
        pass
    e = E()
    e.store, e.drivers, e.paged, e.pages = _Store(revoked), {"postgres": _Driver(works)}, {(0, "orders-db")}, []
    e.log = EventLog("recheck", root=tmp_path)

    async def _health(service):
        return health(service) if health else {"ok": True, "versions": {"orders-db": 2}, "errors": {}}

    async def _page_human(question, credential):
        e.pages.append((question, credential, set(e.paged)))
        return True
    e._health, e._page_human = _health, _page_human
    return e


def test_a_recheck_finds_the_key_still_dead_and_adds_it_to_the_incident(tmp_path, monkeypatch):
    from halflife import recheck

    monkeypatch.setattr(recheck, "SANDBOX", tmp_path)
    (tmp_path / "tracker").mkdir()
    (tmp_path / "tracker" / "INC-002.json").write_text(json.dumps({"id": "INC-002", "severity": "breach"}))
    eng = _engine(tmp_path, works=False)
    item = {"credential": "orders-db", "version": 1, "key": "orders-db@v1", "revoked_at": 1000.0, "due": 1600.0,
            "incident": "INC-002"}
    out = asyncio.run(recheck.run(eng, item))
    assert out["still_dead"] is True and out["services_ok"] is True and eng.pages == []
    assert eng.drivers["postgres"].tried == [("orders_a", "pw1")]
    assert eng.store.marks == [("orders-db", 1, ["proof_at"])] * 2  # our own try is marked before and after it
    inc = json.loads((tmp_path / "tracker" / "INC-002.json").read_text())
    assert inc["severity"] == "breach" and len(inc["rechecks"]) == 1 and inc["rechecks"][0]["still_dead"] is True
    done = [json.loads(line) for line in eng.log.path.read_text().splitlines() if '"recheck.done"' in line]
    assert done[0]["data"]["key"] == "orders-db@v1" and done[0]["data"]["incident"] == "INC-002"


def test_a_key_that_works_again_or_a_sick_service_pages_on_call(tmp_path, monkeypatch):
    from halflife import recheck

    monkeypatch.setattr(recheck, "SANDBOX", tmp_path)
    item = {"credential": "orders-db", "version": 1, "key": "orders-db@v1", "revoked_at": 1000.0, "due": 1600.0,
            "incident": None}
    eng = _engine(tmp_path, works=True)
    out = asyncio.run(recheck.run(eng, item))
    assert out["still_dead"] is False and "WORKS AGAIN" in eng.pages[0][0] and eng.pages[0][1] == "orders-db"
    assert (0, "orders-db") not in eng.pages[0][2]  # a new page, never folded into an earlier one as an update

    def sick(service):
        if service == "cron":
            raise httpx.ConnectError("down")
        return {"ok": True, "versions": {"orders-db": 1 if service == "worker" else 2}, "errors": {}}
    eng = _engine(tmp_path, works=False, health=sick)
    out = asyncio.run(recheck.run(eng, item))
    assert out["still_dead"] is True and out["services_ok"] is False
    assert out["services_not_ok"] == ["worker", "cron (unreachable)"] and "worker" in eng.pages[0][0]


def test_a_recheck_during_a_later_rotation_of_the_same_key_is_not_a_false_page(tmp_path, monkeypatch):
    from halflife import recheck

    monkeypatch.setattr(recheck, "SANDBOX", tmp_path)
    item = {"credential": "orders-db", "version": 1, "key": "orders-db@v1", "revoked_at": 1000.0, "due": 1600.0,
            "incident": None}
    moving = lambda service: {"ok": True, "versions": {"orders-db": 2 if service == "cron" else 3}, "errors": {}}  # noqa: E731
    eng = _engine(tmp_path, works=False, health=moving)  # v2 to v3 in progress: cron still on v2, which still works
    out = asyncio.run(recheck.run(eng, item))
    assert out["still_dead"] is True and out["services_ok"] is True and eng.pages == []


def test_a_key_the_sandbox_reset_since_is_not_rechecked(tmp_path):
    from halflife import recheck

    eng = _engine(tmp_path, works=True, revoked=False)
    item = {"credential": "orders-db", "version": 1, "key": "orders-db@v1", "revoked_at": 1000.0, "due": 1600.0}
    assert asyncio.run(recheck.run(eng, item)) is None
    assert eng.drivers["postgres"].tried == [] and eng.pages == [] and not eng.log.path.exists()


def test_the_report_carries_each_recheck():
    from halflife import incidents

    md = incidents.report({"id": "INC-002", "title": "t", "summary": "s", "proved_dead": True, "rechecks": [
        {"at": 1764438931.0, "still_dead": True, "services_ok": True, "minutes_after_revoke": 10},
        {"at": 1764439531.0, "still_dead": False, "services_ok": True, "minutes_after_revoke": 20}]}, [])
    assert "10 min after the revoke: the old key is still refused; every service healthy on the new key\n" in md
    assert "20 min after the revoke: the old key WORKS AGAIN; every service healthy on the new key (on-call paged)" in md
