"""Real scanner <-> panel test: the C# PanelClient talks to a running panel.

Usage:
    python panel/tests/scanner_integration.py <command that runs the scanner tests> [screenshot.png]
    e.g. python panel/tests/scanner_integration.py "dotnet run --project scanner/tests -c Release"

Starts the panel, imports signatures, creates a PIN, runs the scanner tests with
VERITAS_PANEL_URL / VERITAS_PIN set (they fetch the config and send a report built by the
real C# models), then checks the verdict and renders the report page in Chromium.
"""

import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

PANEL_DIR = Path(__file__).resolve().parent.parent
PORT = 8767
BASE = f"http://127.0.0.1:{PORT}"


def main() -> int:
    command = shlex.split(sys.argv[1])
    screenshot = sys.argv[2] if len(sys.argv) > 2 else None
    db = Path(tempfile.mkdtemp()) / "integration.db"
    env = dict(os.environ, VERITAS_ADMIN_PASSWORD="it-pass", VERITAS_DB=str(db))
    server = subprocess.Popen([sys.executable, "run.py", "--port", str(PORT)], cwd=PANEL_DIR, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(BASE + "/")
                break
            except OSError:
                time.sleep(0.2)

        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

        def call(method, path, body=None):
            req = urllib.request.Request(BASE + path, method=method,
                                         data=json.dumps(body).encode() if body is not None else None,
                                         headers={"Content-Type": "application/json"})
            return json.load(opener.open(req))

        call("POST", "/api/login", {"password": "it-pass"})
        call("POST", "/api/strings/import", {"client": "TestCheat", "dps": "2026/12/06:22:41:09", "pcasvc": "0001a000"})
        check = call("POST", "/api/checks", {"label": "integration"})

        run = subprocess.run(command, env=dict(os.environ, VERITAS_PANEL_URL=BASE, VERITAS_PIN=check["pin"]),
                             capture_output=True, text=True)
        print(run.stdout[-1500:])
        if run.returncode != 0:
            print(run.stderr[-1500:])
            return 1

        detail = call("GET", f"/api/checks/{check['id']}")
        assert detail["status"] == "done", detail["status"]
        assert detail["verdict"] == "detected", detail["verdict"]
        print(f"panel verdict: {detail['verdict']} (report from the C# models accepted)")

        if screenshot:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                browser = p.chromium.launch()
                page = browser.new_page(viewport={"width": 1380, "height": 900})
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.goto(BASE + "/")
                page.fill("#password", "it-pass")
                page.click("button[type=submit]")
                page.wait_for_selector("text=Générer un PIN")
                page.goto(f"{BASE}/#/checks/{check['id']}")
                page.wait_for_selector(".verdict.detected")
                for text in ("loader_x64.exe", "SanDisk Cruzer Blade", "iqvw64e.sys", "Exécutable chargé à la main", "Fichier (PE)", "notes.png", "fsutil usn deletejournal", "Nova Launcher", "Autres Windows"):
                    page.wait_for_selector(f"text={text}")
                assert page.locator("img[src=x]").count() == 0, "HTML from the report was rendered"
                page.screenshot(path=screenshot, full_page=True)
                browser.close()
                assert not errors, errors
            print("browser render: ok")
        return 0
    finally:
        server.terminate()


if __name__ == "__main__":
    sys.exit(main())
