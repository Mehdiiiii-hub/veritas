"""End-to-end tests for the panel API (staff flow + scanner flow)."""

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

PASSWORD = "test-password"


@pytest.fixture()
def client(tmp_path):
    settings = Settings(
        db_path=tmp_path / "t.db",
        admin_password=PASSWORD,
        admin_password_generated=False,
        secret_key=b"k" * 32,
        session_hours=1,
        pin_minutes=30,
        max_result_bytes=1024 * 1024,
        secure_cookies=False,
    )
    with TestClient(create_app(settings)) as c:
        yield c


def login(c):
    r = c.post("/api/login", json={"password": PASSWORD})
    assert r.status_code == 200


def test_staff_api_requires_login(client):
    assert client.get("/api/processes").status_code == 401
    assert client.post("/api/login", json={"password": "nope"}).status_code == 401
    login(client)
    assert client.get("/api/processes").status_code == 200


def test_login_rate_limit(client):
    codes = [client.post("/api/login", json={"password": "bad"}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5
    assert codes[5:] == [429, 429]


def test_import_on_empty_state_creates_three_processes(client):
    login(client)
    sha = "a" * 40
    r = client.post("/api/strings/import", json={
        "client": "TestCheat", "sha1": sha.upper(), "dps": "2024/01/02:03:04:05", "pcasvc": "0001a000",
    })
    assert r.status_code == 200, r.text
    procs = {p["name"]: p for p in r.json()["processes"]}
    assert set(procs) == {"DPS", "PcaSvc", "SHA1"}
    assert procs["SHA1"]["kind"] == "sha1"
    assert procs["SHA1"]["strings"][0]["value"] == sha  # normalised to lowercase
    assert all(p["strings"][0]["client"] == "TestCheat" for p in procs.values())

    # Importing the same file again adds nothing.
    r = client.post("/api/strings/import", json={"client": "TestCheat", "sha1": sha})
    assert r.json()["added"] == [] and len(r.json()["skipped"]) == 1


def test_invalid_sha1_rejected(client):
    login(client)
    r = client.post("/api/strings/import", json={"client": "X", "sha1": "zz"})
    assert r.status_code == 422


def test_full_check_flow(client):
    login(client)
    client.post("/api/strings/import", json={"client": "Eulen", "dps": "2024/01/02:03:04:05"})
    pid = client.post("/api/processes", json={"name": "explorer.exe", "kind": "process"}).json()["id"]
    client.post(f"/api/processes/{pid}/strings", json={"value": "eulen.dll", "client": "Eulen"})

    check = client.post("/api/checks", json={"label": "Joueur #42"}).json()
    pin = check["pin"]
    assert len(pin) == 8 and check["status"] == "pending"

    # The scanner needs no session, only the PIN.
    scanner = TestClient(client.app)
    cfg = scanner.get(f"/api/client/{pin.lower()}/config")
    assert cfg.status_code == 200
    names = {p["name"] for p in cfg.json()["processes"]}
    assert names == {"DPS", "explorer.exe"}

    result = {
        "detections": [{"type": "memory", "process": "DPS", "value": "2024/01/02:03:04:05", "client": "Eulen"}],
        "process_scans": [{"name": "DPS", "status": "ok"}],
        "verdict": "clean",  # a lying scanner must not win
    }
    r = scanner.post(f"/api/client/{pin}/results", json=result)
    assert r.json()["verdict"] == "detected"

    # PIN is single use.
    assert scanner.get(f"/api/client/{pin}/config").status_code == 404
    assert scanner.post(f"/api/client/{pin}/results", json=result).status_code == 404

    detail = client.get(f"/api/checks/{check['id']}").json()
    assert detail["status"] == "done" and detail["verdict"] == "detected"
    assert detail["result"]["detections"][0]["client"] == "Eulen"


def test_incomplete_and_clean_verdicts(client):
    login(client)
    for scans, expected in (([{"name": "DPS", "status": "ok"}], "clean"),
                            ([{"name": "DPS", "status": "access_denied"}], "incomplete"),
                            ([], "incomplete")):
        pin = client.post("/api/checks", json={}).json()["pin"]
        r = client.post(f"/api/client/{pin}/results", json={"detections": [], "process_scans": scans})
        assert r.json()["verdict"] == expected


def test_unknown_pin_and_bad_body(client):
    assert client.get("/api/client/ZZZZZZZZ/config").status_code == 404
    login(client)
    pin = client.post("/api/checks", json={}).json()["pin"]
    r = client.post(f"/api/client/{pin}/results", content=b"not json", headers={"content-type": "application/json"})
    assert r.status_code == 400


def test_security_headers_and_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "script-src 'self'" in r.headers["content-security-policy"]


def test_suspect_verdict_from_high_findings(client):
    login(client)
    pin = client.post("/api/checks", json={}).json()["pin"]
    r = client.post(f"/api/client/{pin}/results", json={
        "detections": [],
        "findings": [{"severity": "medium", "title": "x"}, {"severity": "high", "title": "Service DPS arrêté"}],
        "process_scans": [{"name": "DPS", "status": "service_stopped"}],
    })
    assert r.json()["verdict"] == "suspect"


def test_one_line_download(tmp_path):
    exe = tmp_path / "Veritas.exe"
    settings = Settings(
        db_path=tmp_path / "t.db", admin_password=PASSWORD, admin_password_generated=False, secret_key=b"k" * 32,
        session_hours=1, pin_minutes=30, max_result_bytes=1024 * 1024, secure_cookies=False,
        scanner_exe=exe, public_url="https://panel.example.com",
    )
    with TestClient(create_app(settings)) as c:
        assert c.get("/c").status_code == 404          # not built yet
        exe.write_bytes(b"MZ fake scanner")
        login(c)
        check = c.post("/api/checks", json={"label": "joueur"}).json()
        assert check["scanner_ready"] is True
        assert check["command"] == f"irm https://panel.example.com/c/{check['pin']} | iex"

        script = c.get(f"/c/{check['pin'].lower()}").text
        import hashlib
        assert hashlib.sha256(b"MZ fake scanner").hexdigest().upper() in script
        assert "'--pin','" + check["pin"] + "'" in script
        assert "https://panel.example.com/veritas.exe" in script
        assert script.isascii()
        assert c.get("/c/BAD'PIN").status_code == 404   # no injection into the script
        assert c.get("/veritas.exe").content == b"MZ fake scanner"
