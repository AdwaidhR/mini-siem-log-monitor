#!/usr/bin/env python3
"""Drive the real dashboard in headless Chromium, assert key behaviour, and save screenshots.

Requires: pip install playwright && playwright install chromium
Every screenshot in docs/screenshots/ is produced by this script from the running app.
"""
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from siem.app import create_app  # noqa: E402

OUT = ROOT / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print("ok:", msg)


with tempfile.TemporaryDirectory() as tmp:
    server = make_server("127.0.0.1", 5077, create_app(str(Path(tmp) / "shots.db")), threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:5077/"
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type in ("error", "warning") else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.on("dialog", lambda d: d.accept())

        page.goto(base)
        check(page.locator(".empty").is_visible(), "empty state shown before any data is loaded")
        page.screenshot(path=str(OUT / "00-empty-state.png"))

        page.click("#btn-sample")
        page.wait_for_selector(".kpis")
        check("480 events" in page.inner_text("#range"), "480 sample events analysed")
        check(page.locator("tbody tr.clickable").count() == 17, "17 alerts listed")
        check(page.locator(".kpi").first.inner_text().startswith("1"), "1 critical alert in the severity tile")
        page.screenshot(path=str(OUT / "01-dashboard.png"), full_page=True)

        page.click("tbody tr.clickable >> nth=0")
        page.wait_for_selector("#drawer:not([hidden])")
        check("Successful login after brute-force" in page.inner_text("#drawer h2"), "critical alert opens in the detail drawer")
        check("Accepted password for deploy" in page.inner_text("#drawer pre.evidence"), "evidence shows the raw log lines")
        page.click("#drawer .statusbar button:has-text('Acknowledged')")
        expect(page.locator("#drawer .statusbar button[aria-pressed=true]")).to_have_text("Acknowledged")
        check(True, "triage status changed to Acknowledged")
        page.screenshot(path=str(OUT / "02-alert-detail.png"))
        page.keyboard.press("Escape")
        check(page.locator("#drawer").is_hidden(), "Escape closes the drawer")

        page.click(".kpi >> nth=1")
        expect(page.locator("tbody tr.clickable")).to_have_count(11)
        check(True, "severity tile filters to the 11 high alerts")
        page.click(".kpi >> nth=1")
        page.fill("#search", "192.0.2.44")
        expect(page.locator("tbody tr.clickable")).to_have_count(2)
        check(True, "search for 192.0.2.44 returns its 2 alerts")
        page.screenshot(path=str(OUT / "03-filtered-by-ip.png"), full_page=True)

        page.fill("#search", "")
        expect(page.locator("tbody tr.clickable")).to_have_count(17)
        page.click("button.tab:has-text('Raw events')")
        page.wait_for_selector("td.raw")
        check(page.locator("td.raw").count() == 200, "raw events tab shows the latest 200 events")
        page.screenshot(path=str(OUT / "04-raw-events.png"))

        page.click("#btn-reset")
        page.wait_for_selector(".empty")
        check(True, "clear data returns to the empty state")
        check(not problems, f"no browser console errors or warnings {problems}")
        browser.close()
    server.shutdown()
print("All UI checks passed.")
