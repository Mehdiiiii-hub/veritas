"""Veritas panel — FastAPI application.

Two API surfaces:
  /api/...         staff API (session cookie required, except /api/login)
  /api/client/...  scanner API (authenticated by a one-time PIN)
"""

import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import __version__
from .auth import COOKIE_NAME, RateLimiter, check_password, make_token, verify_token
from .config import Settings, load_settings
from .db import Database

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
PIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I to avoid typos
PIN_LENGTH = 8
NAME_RE = re.compile(r"^[A-Za-z0-9_.\- ]{1,64}$")
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")

# Processes created automatically by the String Builder import (name, kind).
IMPORT_TARGETS = {"dps": ("DPS", "service"), "pcasvc": ("PcaSvc", "service"), "sha1": ("SHA1", "sha1")}


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- models

class LoginIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class ProcessIn(BaseModel):
    name: str
    kind: str

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not NAME_RE.match(v):
            raise ValueError("Name: 1-64 characters, letters, digits, space, . _ -")
        return v

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        if v not in ("service", "process", "sha1"):
            raise ValueError("kind must be service, process or sha1")
        return v


class StringIn(BaseModel):
    value: str = Field(min_length=1, max_length=512)
    client: str = Field(min_length=1, max_length=100)

    @field_validator("value", "client")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("must not be empty")
        return v


class ImportIn(BaseModel):
    client: str = Field(min_length=1, max_length=100)
    sha1: str | None = Field(default=None, max_length=64)
    dps: str | None = Field(default=None, max_length=64)
    pcasvc: str | None = Field(default=None, max_length=64)


class CheckIn(BaseModel):
    label: str = Field(default="", max_length=100)


# ---------------------------------------------------------------- helpers

def normalize_value(kind: str, value: str) -> str:
    if kind == "sha1":
        value = value.lower()
        if not SHA1_RE.match(value):
            raise HTTPException(422, "A SHA-1 string must be 40 hexadecimal characters")
    return value


def compute_verdict(result: dict) -> str:
    """Decide the verdict on the server; the scanner's own claims are not trusted."""
    if result.get("detections"):
        return "detected"
    findings = result.get("findings") or []
    if any(isinstance(f, dict) and f.get("severity") == "high" for f in findings):
        return "suspect"
    scans = result.get("process_scans") or []
    if not scans and not result.get("sha1_scan"):
        return "incomplete"  # nothing was searched: no signatures in the String Builder
    if any(s.get("status") != "ok" for s in scans if isinstance(s, dict)):
        return "incomplete"
    return "clean"


def effective_status(row) -> str:
    if row["status"] != "done" and parse_iso(row["expires_at"]) < utcnow():
        return "expired"
    return row["status"]


def check_to_dict(row, with_result: bool = False) -> dict:
    out = {
        "id": row["id"],
        "pin": row["pin"],
        "label": row["label"],
        "status": effective_status(row),
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "verdict": row["verdict"],
    }
    if with_result:
        out["result"] = json.loads(row["result_json"]) if row["result_json"] else None
    return out


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ---------------------------------------------------------------- app factory

def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    login_limiter = RateLimiter(max_hits=5, window_s=60)
    client_limiter = RateLimiter(max_hits=30, window_s=60)

    app = FastAPI(title="Veritas Panel", version=__version__, docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.db = db

    if settings.admin_password_generated:
        print("\n  [veritas] No VERITAS_ADMIN_PASSWORD set. Generated staff password:")
        print(f"  [veritas]   {settings.admin_password}\n")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def require_staff(request: Request) -> None:
        if not verify_token(settings.secret_key, request.cookies.get(COOKIE_NAME)):
            raise HTTPException(401, "Not authenticated")

    staff = [Depends(require_staff)]

    # ------------------------------------------------------------ one-line download for the player
    exe_hash: dict = {}

    def scanner_sha256() -> str | None:
        exe = settings.scanner_exe
        if not exe.is_file():
            return None
        stamp = (exe.stat().st_mtime_ns, exe.stat().st_size)
        if exe_hash.get("stamp") != stamp:
            digest = hashlib.sha256()
            with exe.open("rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    digest.update(chunk)
            exe_hash.update(stamp=stamp, sha256=digest.hexdigest().upper())
        return exe_hash["sha256"]

    def public_base(request: Request) -> str:
        return settings.public_url or str(request.base_url).rstrip("/")

    @app.get("/veritas.exe")
    def download_scanner():
        if scanner_sha256() is None:
            raise HTTPException(404, "Scanner not built on this panel (dist/Veritas.exe)")
        return FileResponse(settings.scanner_exe, media_type="application/vnd.microsoft.portable-executable",
                            filename="Veritas.exe", headers={"Cache-Control": "no-cache"})

    @app.get("/c", response_class=PlainTextResponse)
    @app.get("/c/{pin}", response_class=PlainTextResponse)
    def check_script(request: Request, pin: str = ""):
        """`irm https://panel/c/PIN | iex`: downloads Veritas, checks its SHA-256, starts the check as admin."""
        pin = pin.strip().upper()
        if pin and (len(pin) != PIN_LENGTH or any(c not in PIN_ALPHABET for c in pin)):
            raise HTTPException(404, "Unknown PIN")
        sha = scanner_sha256()
        if sha is None:
            raise HTTPException(404, "Scanner not built on this panel (dist/Veritas.exe)")
        base = public_base(request)
        args = f"'check','--panel','{base}'" + (f",'--pin','{pin}'" if pin else "")
        script = f"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$exe = Join-Path $env:TEMP 'Veritas.exe'
Write-Host 'Veritas : telechargement...' -ForegroundColor Magenta
Invoke-WebRequest '{base}/veritas.exe' -OutFile $exe -UseBasicParsing
if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne '{sha}') {{ Remove-Item $exe -Force; throw 'Veritas : fichier altere, lancement annule.' }}
Write-Host 'Veritas : accepte la fenetre administrateur pour lancer le check.' -ForegroundColor Magenta
Start-Process $exe -Verb RunAs -ArgumentList @({args})
"""
        return PlainTextResponse(script, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})

    # ------------------------------------------------------------ auth

    @app.post("/api/login")
    def login(body: LoginIn, request: Request, response: Response):
        if not login_limiter.hit(client_ip(request)):
            raise HTTPException(429, "Too many attempts, wait a minute")
        if not check_password(settings.admin_password, body.password):
            raise HTTPException(401, "Wrong password")
        response.set_cookie(
            COOKIE_NAME,
            make_token(settings.secret_key, settings.session_hours),
            max_age=settings.session_hours * 3600,
            httponly=True,
            samesite="strict",
            secure=settings.secure_cookies,
        )
        return {"ok": True}

    @app.post("/api/logout")
    def logout(response: Response):
        response.delete_cookie(COOKIE_NAME)
        return {"ok": True}

    @app.get("/api/me", dependencies=staff)
    def me():
        return {"user": "staff", "version": __version__}

    # ------------------------------------------------------------ processes & strings

    def list_processes(conn) -> list[dict]:
        procs = conn.execute("SELECT id, name, kind FROM processes ORDER BY id").fetchall()
        strings = conn.execute(
            "SELECT id, process_id, value, client, created_at FROM strings ORDER BY id"
        ).fetchall()
        by_proc: dict[int, list] = {p["id"]: [] for p in procs}
        for s in strings:
            by_proc[s["process_id"]].append(
                {"id": s["id"], "value": s["value"], "client": s["client"], "created_at": s["created_at"]}
            )
        return [{"id": p["id"], "name": p["name"], "kind": p["kind"], "strings": by_proc[p["id"]]} for p in procs]

    @app.get("/api/processes", dependencies=staff)
    def get_processes():
        with db.tx() as conn:
            return {"processes": list_processes(conn)}

    @app.post("/api/processes", dependencies=staff, status_code=201)
    def add_process(body: ProcessIn):
        with db.tx() as conn:
            exists = conn.execute("SELECT 1 FROM processes WHERE name = ?", (body.name,)).fetchone()
            if exists:
                raise HTTPException(409, f"A process named {body.name} already exists")
            cur = conn.execute("INSERT INTO processes (name, kind) VALUES (?, ?)", (body.name, body.kind))
            return {"id": cur.lastrowid, "name": body.name, "kind": body.kind, "strings": []}

    @app.delete("/api/processes/{process_id}", dependencies=staff)
    def delete_process(process_id: int):
        with db.tx() as conn:
            cur = conn.execute("DELETE FROM processes WHERE id = ?", (process_id,))
            if cur.rowcount == 0:
                raise HTTPException(404, "Process not found")
        return {"ok": True}

    @app.post("/api/processes/{process_id}/strings", dependencies=staff, status_code=201)
    def add_string(process_id: int, body: StringIn):
        with db.tx() as conn:
            proc = conn.execute("SELECT kind FROM processes WHERE id = ?", (process_id,)).fetchone()
            if not proc:
                raise HTTPException(404, "Process not found")
            value = normalize_value(proc["kind"], body.value)
            dup = conn.execute(
                "SELECT 1 FROM strings WHERE process_id = ? AND value = ?", (process_id, value)
            ).fetchone()
            if dup:
                raise HTTPException(409, "This string already exists for this process")
            cur = conn.execute(
                "INSERT INTO strings (process_id, value, client) VALUES (?, ?, ?)",
                (process_id, value, body.client),
            )
            return {"id": cur.lastrowid, "value": value, "client": body.client}

    @app.delete("/api/strings/{string_id}", dependencies=staff)
    def delete_string(string_id: int):
        with db.tx() as conn:
            cur = conn.execute("DELETE FROM strings WHERE id = ?", (string_id,))
            if cur.rowcount == 0:
                raise HTTPException(404, "String not found")
        return {"ok": True}

    @app.post("/api/strings/import", dependencies=staff)
    def import_strings(body: ImportIn):
        """Import the signatures extracted from an uploaded .exe/.dll.

        Each signature goes to its own process (DPS, PcaSvc, SHA1); any of those
        processes that does not exist yet is created.
        """
        client = body.client.strip()
        if not client:
            raise HTTPException(422, "Client name is required")
        values = {k: (getattr(body, k) or "").strip() for k in IMPORT_TARGETS}
        if not any(values.values()):
            raise HTTPException(422, "Nothing to import")

        added, skipped = [], []
        with db.tx() as conn:
            for key, (name, kind) in IMPORT_TARGETS.items():
                value = values[key]
                if not value:
                    continue
                value = normalize_value(kind, value)
                proc = conn.execute("SELECT id FROM processes WHERE name = ?", (name,)).fetchone()
                if proc:
                    pid = proc["id"]
                else:
                    pid = conn.execute(
                        "INSERT INTO processes (name, kind) VALUES (?, ?)", (name, kind)
                    ).lastrowid
                dup = conn.execute(
                    "SELECT 1 FROM strings WHERE process_id = ? AND value = ?", (pid, value)
                ).fetchone()
                if dup:
                    skipped.append({"process": name, "value": value})
                    continue
                conn.execute(
                    "INSERT INTO strings (process_id, value, client) VALUES (?, ?, ?)", (pid, value, client)
                )
                added.append({"process": name, "value": value})
            processes = list_processes(conn)
        return {"added": added, "skipped": skipped, "processes": processes}

    # ------------------------------------------------------------ checks (PINs)

    @app.get("/api/checks", dependencies=staff)
    def get_checks():
        with db.tx() as conn:
            rows = conn.execute("SELECT * FROM checks ORDER BY id DESC LIMIT 200").fetchall()
        return {"checks": [check_to_dict(r) for r in rows]}

    @app.post("/api/checks", dependencies=staff, status_code=201)
    def create_check(body: CheckIn, request: Request):
        expires = iso(utcnow() + timedelta(minutes=settings.pin_minutes))
        with db.tx() as conn:
            for _ in range(10):
                pin = "".join(secrets.choice(PIN_ALPHABET) for _ in range(PIN_LENGTH))
                if not conn.execute("SELECT 1 FROM checks WHERE pin = ?", (pin,)).fetchone():
                    break
            else:  # pragma: no cover - 32^8 PINs, collisions are practically impossible
                raise HTTPException(500, "Could not generate a unique PIN")
            cur = conn.execute(
                "INSERT INTO checks (pin, label, expires_at) VALUES (?, ?, ?)",
                (pin, body.label.strip(), expires),
            )
            row = conn.execute("SELECT * FROM checks WHERE id = ?", (cur.lastrowid,)).fetchone()
        out = check_to_dict(row)
        out["command"] = f"irm {public_base(request)}/c/{pin} | iex"
        out["scanner_ready"] = scanner_sha256() is not None
        return out

    @app.get("/api/checks/{check_id}", dependencies=staff)
    def get_check(check_id: int):
        with db.tx() as conn:
            row = conn.execute("SELECT * FROM checks WHERE id = ?", (check_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Check not found")
        return check_to_dict(row, with_result=True)

    @app.delete("/api/checks/{check_id}", dependencies=staff)
    def delete_check(check_id: int):
        with db.tx() as conn:
            cur = conn.execute("DELETE FROM checks WHERE id = ?", (check_id,))
            if cur.rowcount == 0:
                raise HTTPException(404, "Check not found")
        return {"ok": True}

    # ------------------------------------------------------------ scanner (client) API

    def open_check(conn, pin: str):
        row = conn.execute("SELECT * FROM checks WHERE pin = ?", (pin.upper(),)).fetchone()
        if not row or effective_status(row) not in ("pending", "running"):
            # One message for unknown, used and expired PINs: nothing to learn by probing.
            raise HTTPException(404, "Invalid or expired PIN")
        return row

    @app.get("/api/client/{pin}/config")
    def client_config(pin: str, request: Request):
        if not client_limiter.hit(client_ip(request)):
            raise HTTPException(429, "Too many requests")
        with db.tx() as conn:
            row = open_check(conn, pin)
            if row["status"] == "pending":
                conn.execute(
                    "UPDATE checks SET status = 'running', started_at = ? WHERE id = ?",
                    (iso(utcnow()), row["id"]),
                )
            processes = [p for p in list_processes(conn) if p["strings"]]
        return {
            "check_id": row["id"],
            "label": row["label"],
            "expires_at": row["expires_at"],
            "processes": [
                {
                    "name": p["name"],
                    "kind": p["kind"],
                    "strings": [{"id": s["id"], "value": s["value"], "client": s["client"]} for s in p["strings"]],
                }
                for p in processes
            ],
        }

    @app.post("/api/client/{pin}/results")
    async def client_results(pin: str, request: Request):
        if not client_limiter.hit(client_ip(request)):
            raise HTTPException(429, "Too many requests")
        body = await request.body()
        if len(body) > settings.max_result_bytes:
            raise HTTPException(413, "Result too large")
        try:
            result = json.loads(body)
        except json.JSONDecodeError:
            raise HTTPException(400, "Body must be JSON")
        if not isinstance(result, dict):
            raise HTTPException(400, "Body must be a JSON object")

        verdict = compute_verdict(result)
        with db.tx() as conn:
            row = open_check(conn, pin)
            conn.execute(
                "UPDATE checks SET status = 'done', finished_at = ?, verdict = ?, result_json = ?, "
                "started_at = COALESCE(started_at, ?) WHERE id = ?",
                (iso(utcnow()), verdict, json.dumps(result), iso(utcnow()), row["id"]),
            )
        return {"ok": True, "verdict": verdict}

    # ------------------------------------------------------------ frontend

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        detail = getattr(exc, "detail", "Not found")
        return JSONResponse({"detail": detail}, status_code=404)

    return app
