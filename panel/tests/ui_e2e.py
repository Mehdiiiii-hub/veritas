"""Browser test of the whole staff flow. Usage: python tests/ui_e2e.py <sample.exe> <screenshot_dir>"""
import json, os, subprocess, sys, time, urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

sample, shots = sys.argv[1], sys.argv[2]
os.makedirs(shots, exist_ok=True)
env = dict(os.environ, VERITAS_ADMIN_PASSWORD="pw-test", VERITAS_DB="/tmp/veritas-e2e.db")
if os.path.exists("/tmp/veritas-e2e.db"): os.remove("/tmp/veritas-e2e.db")
PANEL_DIR = Path(__file__).resolve().parent.parent
srv = subprocess.Popen([sys.executable, "run.py", "--port", "8765"], env=env, cwd=PANEL_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
BASE = "http://127.0.0.1:8765"
try:
    for _ in range(50):
        try: urllib.request.urlopen(BASE + "/"); break
        except Exception: time.sleep(0.2)
    problems = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1380, "height": 900})
        page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
        page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
        page.on("dialog", lambda d: d.accept())
        page.goto(BASE + "/")
        page.wait_for_selector("#login-form")
        page.screenshot(path=f"{shots}/1-login.png")
        page.fill("#password", "wrong"); page.click("button[type=submit]")
        page.wait_for_selector("#login-error:has-text('incorrect')")
        page.fill("#password", "pw-test"); page.click("button[type=submit]")
        page.wait_for_selector("text=Générer un PIN")

        # String Builder: upload a real PE, import
        page.click("[data-nav=strings]")
        page.wait_for_selector("text=File Upload")
        page.set_input_files("input[type=file]", sample)
        page.wait_for_selector("text=Import Strings")
        page.screenshot(path=f"{shots}/2-upload.png", full_page=True)
        page.click("text=Import Strings")
        page.wait_for_selector("text=3 string(s) importée(s)")
        page.wait_for_selector(".card h2:has-text('PcaSvc')")
        # Manual process + string
        page.click("text=Ajouter un processus manuellement")
        page.fill("input[placeholder^='Nom du service']", "explorer.exe")
        page.select_option("select", "process")
        page.click("details form button")
        page.wait_for_selector(".card h2:has-text('explorer.exe')")
        card = page.locator(".card", has=page.locator("h2", has_text="explorer.exe"))
        card.locator("input[placeholder='String à chercher']").fill("skript.gg")
        card.locator("input[placeholder^='Nom du client']").fill("Skript")
        card.locator("button:has-text('Ajouter')").click()
        page.wait_for_selector("td:has-text('skript.gg')")
        page.evaluate("window.scrollTo(0, 0)"); page.wait_for_timeout(3500)  # let the toast fade
        page.screenshot(path=f"{shots}/3-strings.png", full_page=True)

        # Checks: create PIN
        page.click("[data-nav=checks]")
        page.fill("input[placeholder^='Pseudo']", "Joueur_42")
        page.click("text=Générer un PIN")
        page.wait_for_selector(".pin")
        pin = page.inner_text(".pin")
        page.screenshot(path=f"{shots}/4-pin.png", full_page=True)

        # Act as the scanner
        cfg = json.load(urllib.request.urlopen(f"{BASE}/api/client/{pin}/config"))
        dps = next(p for p in cfg["processes"] if p["name"] == "DPS")["strings"][0]
        xss = '<img src=x onerror="document.title=\'pwned\'">C:\\Users\\p\\x.exe'
        result = {
            "scanner_version": "1.0.0", "duration_ms": 8421,
            "system": {"machine_name": "DESKTOP-ABC", "user_name": "player", "os_version": "Windows 11 Pro 23H2 (22631)",
                       "install_date": "2025-03-01T10:00:00Z", "last_boot": "2026-12-08T09:12:00Z", "vm_indicators": []},
            "detections": [
                {"type": "memory", "process": "DPS", "kind": "service", "pid": 1234, "string_id": dps["id"],
                 "value": dps["value"], "client": dps["client"], "encoding": "utf16"},
                {"type": "sha1", "value": "a" * 40, "client": "Skript", "path": xss, "source": "BAM"},
            ],
            "process_scans": [
                {"name": "DPS", "kind": "service", "pid": 1234, "status": "ok", "regions": 412, "bytes_scanned": 48_000_000, "duration_ms": 900},
                {"name": "PcaSvc", "kind": "service", "pid": 2200, "status": "ok", "regions": 300, "bytes_scanned": 31_000_000, "duration_ms": 700},
                {"name": "explorer.exe", "kind": "process", "pid": 5120, "status": "ok", "regions": 2100, "bytes_scanned": 410_000_000, "duration_ms": 5200},
            ],
            "sha1_scan": {"files_hashed": 213},
            "usb_devices": [{"name": "SanDisk Cruzer Blade USB Device", "serial": "4C530001230315", "present": False,
                             "last_arrival": "2026-12-08T09:05:00Z", "last_removal": "2026-12-08T09:28:00Z"}],
            "drivers": [{"name": "iqvw64e.sys", "path": "C:\\Users\\p\\AppData\\Local\\Temp\\iqvw64e.sys", "loaded": True, "signed": True, "exists": True}],
            "security": {"secure_boot": False, "test_signing": True, "memory_integrity": False, "defender_realtime": True},
            "file_events": [
                {"time": "2026-12-07T00:58:02Z", "action": "renamed", "name": "Capcut.exe", "old_name": "loader_x64.exe",
                 "folder": "C:\\Users\\p\\Downloads\\aa", "full_path": "C:\\Users\\p\\Downloads\\aa\\Capcut.exe"},
                {"time": "2026-12-07T01:05:40Z", "action": "deleted", "name": "Capcut.exe",
                 "folder": "C:\\Users\\p\\Downloads\\aa", "full_path": "C:\\Users\\p\\Downloads\\aa\\Capcut.exe"},
            ],
            "execution_traces": [
                {"name": "Capcut.exe", "path": "C:\\Users\\p\\Downloads\\aa\\Capcut.exe", "compiled": "2026/12/06:22:41:09",
                 "sources": ["DPS", "PcaSvc"], "exists": False},
                {"name": "Discord.exe", "path": "C:\\Users\\p\\AppData\\Local\\Discord\\app-1.0.9270\\Discord.exe",
                 "sources": ["PcaSvc"], "exists": True, "signed": True},
            ],
            "findings": [
                {"severity": "high", "category": "FiveM", "title": "Module suspect chargé dans FiveM_b3258_GTAProcess",
                 "detail": "DLL non signée, hors des dossiers de FiveM et du jeu", "path": "C:\\Users\\p\\AppData\\Local\\Temp\\x64.dll"},
                {"severity": "high", "category": "Altération", "title": "Journal Security effacé",
                 "detail": "Effacer les journaux Windows supprime l'historique.", "time": "2026-12-08T09:20:00Z"},
                {"severity": "medium", "category": "Exécution", "title": "Programme suspect exécuté", "path": xss,
                 "detail": "non signé, lancé depuis Téléchargements", "time": "2026-12-08T09:30:00Z"},
                {"severity": "info", "category": "Contexte", "title": "FiveM n'était pas lancé"},
            ],
            "bam": [{"path": xss, "last_run": "2026-12-08T09:30:00Z"}, {"path": "C:\\Windows\\explorer.exe", "last_run": "2026-12-08T09:13:00Z"}],
            "prefetch": [{"name": "SKRIPT.EXE-1A2B3C4D.pf", "last_write": "2026-12-08T09:29:00Z"}],
            "recycle_bin": {"last_modified": "2026-12-08T09:31:00Z"},
            "errors": [],
        }
        req = urllib.request.Request(f"{BASE}/api/client/{pin}/results", data=json.dumps(result).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        assert json.load(urllib.request.urlopen(req))["verdict"] == "detected"

        page.wait_for_selector("text=Voir le résultat", timeout=10000)
        page.click("text=Voir le résultat")
        page.wait_for_selector(".verdict.detected")
        page.wait_for_selector("text=Journal Security effacé")
        page.wait_for_selector("text=2026/12/06:22:41:09")
        page.wait_for_selector("text=loader_x64.exe")
        page.wait_for_selector("text=SanDisk Cruzer Blade USB Device")
        page.wait_for_selector("text=iqvw64e.sys")
        page.wait_for_timeout(300)
        assert page.title() != "pwned", "XSS executed!"
        assert page.locator("img[src=x]").count() == 0, "HTML from scanner was rendered"
        page.evaluate("window.scrollTo(0, 0)")
        page.screenshot(path=f"{shots}/5-result.png", full_page=True)

        page.set_viewport_size({"width": 420, "height": 900})
        page.goto(BASE + "/#/strings"); page.wait_for_selector("text=File Upload")
        page.screenshot(path=f"{shots}/6-mobile.png", full_page=False)
        b.close()
    print("PROBLEMS:", problems or "none")
    print("E2E OK")
finally:
    srv.terminate()
