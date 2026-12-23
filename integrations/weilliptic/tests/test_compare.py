"""Comparison server, export format and optional local Rust replay."""

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from threading import Event, Thread

import pytest

from integrations.weilliptic import compare


@pytest.fixture
def template(tmp_path, monkeypatch):
    path = tmp_path / "compare.html"
    path.write_text(f"<script>const data={compare.MARKER}</script>", encoding="utf-8")
    monkeypatch.setattr(compare, "TEMPLATE", path)
    return path


def test_export_is_offline_and_script_safe(template, tmp_path, monkeypatch):
    text = "</script>\u2028é"
    monkeypatch.setattr(compare, "compare", lambda case, reader: {"case": case, "text": text})
    output = tmp_path / "output.html"
    compare.export(output, compare.default_reader())
    html = output.read_text(encoding="ascii")
    assert html.count("</script>") == 1 and compare.MARKER not in html
    payload = json.loads(html.removeprefix("<script>const data=").removesuffix("</script>"))
    assert payload == {case: {"case": case, "text": text} for case in compare.CASES}
    assert compare.MARKER in template.read_text()


@pytest.fixture
def server(template):
    with compare.make_server(0, compare.default_reader()) as http:
        assert http.server_address[0] == "127.0.0.1"
        thread = Thread(target=http.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield http
        finally:
            http.shutdown()
            thread.join()


def request(server, method="POST", path="/run/allowed", **kwargs):
    client = HTTPConnection(*server.server_address, timeout=5)
    try:
        client.request(method, path, **kwargs)
        response = client.getresponse()
        assert response.getheader("Access-Control-Allow-Origin") is None
        return response.status, response.read().decode()
    finally:
        client.close()


def test_loopback_routes_and_request_checks(server, template, monkeypatch):
    calls = []
    monkeypatch.setattr(compare, "compare", lambda case, reader: calls.append(case))
    assert request(server, "GET", "/") == (200, template.read_text())
    navigation = {
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Site": "cross-site",
    }
    assert request(server, "GET", "/", headers=navigation)[0] == 200
    assert request(server, "GET", "/", headers={**navigation, "Host": "elsewhere"})[0] == 403
    assert request(server, headers=navigation)[0] == 403
    assert request(server, "GET", "/run/allowed")[0] == 404
    for path in (
        "/run/bogus",
        "/run/allowed?x=1",
        "/run/allowed/",
        "/run/../demo",
        "//run/allowed",
    ):
        assert request(server, path=path)[0] == 404
    assert request(server, headers={"Host": "foreign.invalid"})[0] == 403
    assert request(server, headers={"Origin": "https://foreign.invalid"})[0] == 403
    assert request(server, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert request(server, body=b"unexpected")[0] == 400
    assert request(server, headers={"Transfer-Encoding": "chunked"})[0] == 400
    assert not calls


def test_only_one_pair_runs_at_a_time(server, monkeypatch):
    started, finish = Event(), Event()

    def pause(case, reader):
        started.set()
        assert finish.wait(5)
        return {"case": case}

    monkeypatch.setattr(compare, "compare", pause)
    headers = {"Origin": f"http://127.0.0.1:{server.server_port}"}
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(request, server, headers=headers)
        try:
            assert started.wait(3)
            assert request(server)[0] == 409
        finally:
            finish.set()
        assert first.result() == (200, json.dumps({"case": "allowed"}))
    assert request(server)[0] == 200


def test_reader_exit_must_agree_with_its_verdict(tmp_path, monkeypatch):
    def failed(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, '{"ok":true,"reason":""}')

    monkeypatch.setattr(subprocess, "run", failed)
    with pytest.raises(ValueError, match="exit status"):
        compare._read(compare.default_reader(), {}, tmp_path / "snapshot.json")


@pytest.mark.skipif(not compare.default_reader().is_file(), reason="Rust reader is not built")
@pytest.mark.parametrize("case", compare.CASES)
def test_two_python_processes_and_rust_reader(case):
    row = compare.compare(case, compare.default_reader())
    base, full = row["baseline"], row["integrated"]
    assert row["case"] == base["case"] == full["case"] == case
    assert base["commitment"]["session_id"] != full["commitment"]["session_id"]
    assert len(base["trace"]) == 1 and len(full["trace"]) == 2
    assert row["observations"]["request"] == {
        "target": "private/note" if case == "outside" else "workspace/note",
        "operation": "write",
    }
    assert ("replay" in row["observations"]) == (case == "hidden-retry")
    assert row["observations"]["result"]["store"] == base["store"] == full["store"]
    assert row["observations"]["verdict"] == base["verdict"]
    assert base["verdict"]["violated"] == full["verdicts"]["VAI"]["violated"]
    assert len(full["trace"][1]["result"]["records"]) == (3 if case == "missing" else 4)
    assert row["snapshot"]["count"] == (5 if case == "hidden-retry" else 4)
    assert row["reader"]["ok"] is (case not in {"missing", "late-handoff", "hidden-retry"})
