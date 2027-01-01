"""Browser-only checks against the disposable container started by container.sh."""

import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

origin, container = sys.argv[1:]


def docker(*args):
    subprocess.run(["docker", *args], check=True)


def wait_for_state(page, predicate):
    # Playwright's wait_for_function uses eval in the page, which CSP forbids.
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if page.evaluate(predicate):
            return
        time.sleep(0.1)
    raise AssertionError(f"Service worker state timed out: {predicate}")


def open_portal(context):
    page = context.new_page()
    page.set_default_timeout(20000)
    page.goto(origin)
    page.get_by_role("heading", name="DNS filtering").wait_for()
    page.get_by_text("Preview mode.", exact=False).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    wait_for_state(page, "() => !!navigator.serviceWorker.controller")
    return page


def check_cache(page):
    paths = page.evaluate("""async () => {
      const names = (await caches.keys()).filter(k => k.startsWith('dns-controller-shell-'));
      if (names.length !== 1) throw Error('Unexpected caches: ' + names);
      const cache = await caches.open(names[0]);
      return (await cache.keys()).map(r => new URL(r.url).pathname);
    }""")
    assert {"/pwa/offline.html", "/pwa/globe.svg", "/pwa/public-sans.woff2"} <= set(paths)
    assert {f"/pwa/obsidian-{size}.png" for size in (180, 192, 512)} <= set(paths)
    assert any(p.endswith(".wasm") for p in paths)
    assert all(p.startswith("/pwa/") or p.endswith((".wasm", ".js", ".css")) for p in paths)
    assert not any(p.startswith(("/api/", "/health/")) for p in paths)


CATEGORIES = {
    "Ads & Trackers": "block_ads",
    "Malware & Phishing": "block_malware",
    "Adult Content": "block_adult",
    "Gambling": "block_gambling",
}


def check_categories(page):
    switches = {key: page.get_by_role("switch", name=name, exact=True)
                for name, key in CATEGORIES.items()}
    expect(page.get_by_role("switch")).to_have_count(4)
    expect(page.locator('.categories .row svg.icon[aria-hidden="true"]')).to_have_count(4)
    # WebDriver previously enabled Pro and saved a custom domain.
    selected = {key: key == "block_ads" for key in switches}
    original = page.get_by_label("Block", exact=True).input_value()
    assert original == "news.example.org"
    for _ in range(2):
        for key, switch in switches.items():
            expect(switch).to_have_attribute("aria-checked", str(selected[key]).lower())
            with page.expect_response(lambda r: r.request.method == "PUT") as response:
                switch.click()
            assert response.value.ok
            selected[key] = not selected[key]
            prefs = response.value.json()["preferences"]
            assert {k: prefs[k] for k in switches} == selected
            assert prefs["block"] == [original]
            expect(switch).to_have_attribute("aria-checked", str(selected[key]).lower())
        page.reload()
        for key, switch in switches.items():
            expect(switch).to_have_attribute("aria-checked", str(selected[key]).lower())


def check_draft(page):
    allow = page.get_by_label("Allow", exact=True)
    save = page.get_by_role("button", name="Save rules")
    original = allow.input_value()
    allow.fill("https://bad.example")
    for name in CATEGORIES:
        expect(page.get_by_role("switch", name=name)).to_be_disabled()
    with page.expect_response(lambda r: r.request.method == "PUT") as response:
        save.click()
    assert response.value.status == 400
    headers = response.value.request.all_headers()
    assert headers["x-expected-address"] == page.locator(".title code").inner_text()
    page.locator("[role=alert]", has_text="Check domain names.").wait_for()
    page.get_by_role("button", name="Refresh").click()
    page.locator("aside", has_text="Unsaved domain changes").wait_for()
    assert allow.input_value() == "https://bad.example"
    page.get_by_role("button", name="Discard").click()
    page.get_by_text("Preview mode.", exact=False).wait_for()
    assert allow.input_value() == original
    for name in CATEGORIES:
        expect(page.get_by_role("switch", name=name)).to_be_enabled()
    assert page.locator("#startup").count() == 0


def check_update(context, page):
    # Simulate a release, without rebuilding or changing the source checkout.
    with tempfile.TemporaryDirectory() as tmp:
        worker = Path(tmp) / "sw.js"
        target = container + ":/app/dist/sw.js"
        docker("cp", target, str(worker))
        worker.write_text(worker.read_text().replace('prefix + "', 'prefix + "next-', 1))
        docker("cp", str(worker), target)
    page.locator("textarea").first.fill("unsaved.example.org")
    page.evaluate("async () => { await (await navigator.serviceWorker.ready).update() }")
    wait_for_state(page, "async () => !!(await navigator.serviceWorker.getRegistration())?.waiting")
    assert page.locator("textarea").first.input_value() == "unsaved.example.org"
    page.close()
    page = open_portal(context)
    wait_for_state(page, """async () => {
        const keys = await caches.keys();
        return keys.length === 1 && keys[0].startsWith('dns-controller-shell-next-');
    }""")
    check_cache(page)


with sync_playwright() as pw:
    for engine, profile in [(pw.webkit, "iPhone 13"), (pw.chromium, "Pixel 5"), (pw.chromium, None)]:
        options = {"channel": "chrome"} if engine == pw.chromium else {}
        browser = engine.launch(**options)
        context = browser.new_context(**(pw.devices[profile] if profile else {}))
        page = open_portal(context)
        check_categories(page)
        check_draft(page)
        manifest = context.request.get(origin + "/pwa/manifest.webmanifest").json()
        assert manifest["display"] == "standalone" and manifest["start_url"] == "/"
        for icon in manifest["icons"]:
            image = context.request.get(origin + "/pwa/" + icon["src"]).body()
            assert image.startswith(b"\x89PNG")
            assert [int.from_bytes(image[i:i+4], "big") for i in (16, 20)] == [
                int(n) for n in icon["sizes"].split("x")]
        check_cache(page)
        if engine == pw.chromium:
            session = context.new_cdp_session(page)
            assert session.send("Page.getAppManifest")["errors"] == []
        # Stop the server itself so the worker and page both lose connectivity.
        docker("stop", "-t", "1", container)
        try:
            page.reload()
            print("Disconnected:", page.locator("body").inner_text()[:160])
            page.get_by_role("heading", name="DNS Controller is offline").wait_for()
            assert page.locator("textarea, input, button").count() == 0
            assert page.evaluate("""async () => {
                try { await fetch('/api/device'); return false; } catch { return true; }
            }""")
        finally:
            docker("start", container)
        for _ in range(20):
            if subprocess.run(["curl", "-fsS", origin + "/health/ready"]).returncode == 0:
                break
            time.sleep(1)
        page.get_by_role("link", name="Try again").click()
        page.get_by_text("Preview mode.", exact=False).wait_for()
        check_cache(page)
        if not profile:
            check_update(context, page)
        print("Verified", engine.name, profile or "desktop")
        browser.close()
