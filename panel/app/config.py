"""Runtime configuration, read from environment variables."""

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    db_path: Path
    admin_password: str
    admin_password_generated: bool
    secret_key: bytes
    session_hours: int
    pin_minutes: int
    max_result_bytes: int
    secure_cookies: bool
    scanner_exe: Path = Path(__file__).resolve().parents[2] / "dist" / "Veritas.exe"
    public_url: str = ""


def load_settings() -> Settings:
    password = os.environ.get("VERITAS_ADMIN_PASSWORD", "")
    generated = False
    if not password:
        # No password configured: generate one and print it once at startup.
        password = secrets.token_urlsafe(12)
        generated = True

    secret = os.environ.get("VERITAS_SECRET_KEY")
    secret_key = secret.encode() if secret else secrets.token_bytes(32)

    return Settings(
        db_path=Path(os.environ.get("VERITAS_DB", "veritas.db")),
        admin_password=password,
        admin_password_generated=generated,
        secret_key=secret_key,
        session_hours=int(os.environ.get("VERITAS_SESSION_HOURS", "12")),
        pin_minutes=int(os.environ.get("VERITAS_PIN_MINUTES", "30")),
        max_result_bytes=int(os.environ.get("VERITAS_MAX_RESULT_BYTES", str(24 * 1024 * 1024))),
        secure_cookies=os.environ.get("VERITAS_SECURE_COOKIES", "0") == "1",
        scanner_exe=Path(os.environ.get("VERITAS_SCANNER_EXE", str(Path(__file__).resolve().parents[2] / "dist" / "Veritas.exe"))),
        public_url=os.environ.get("VERITAS_PUBLIC_URL", "").rstrip("/"),
    )
