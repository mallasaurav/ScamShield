"""Run against an isolated test server with a trained model."""

import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

BASE = os.getenv("TEST_URL", "http://127.0.0.1:8318")


def check(browser, width):
    page = browser.new_page(
        viewport={"width": width, "height": 900}, reduced_motion="reduce"
    )
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on(
        "request",
        lambda req: (
            errors.append(req.url) if not req.url.startswith(BASE + "/") else None
        ),
    )

    def shot(name):
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        if os.getenv("CAPTURE") and width == 1360:
            page.evaluate("window.scrollTo(0,0)")
            page.screenshot(
                path=Path("docs/screenshots") / (name + ".png"), full_page=True
            )

    def nav(path):
        page.locator('nav a[href="/' + path + '"]').click()
        expect(page).to_have_url(BASE + "/" + path)
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    page.goto(BASE)
    expect(page.locator("header small")).to_contain_text("ML + rules")
    expect(page.locator("#records")).to_contain_text("No saved")
    shot("home")
    for path in ["message", "url"]:
        nav(path)
        field = page.locator("#value")
        field.fill("   " if path == "message" else "javascript:alert(1)")
        page.click(".primary")
        expect(page.locator("#error")).to_contain_text("Enter")
        for sample, level in [(1, "Low"), (0, "High")]:
            page.click(f'[data-example="{sample}"]')
            page.click(".primary")
            expect(page.locator("#result h2")).to_contain_text(level + " risk")
            expect(page.locator("#result")).to_contain_text("Recommended next steps")
        shot(path)
        page.uncheck("#save")
        field.fill("<script>alert(1)</script>" if path == "message" else "bit.ly/test")
        page.click(".primary")
        expect(page.locator("#result")).to_be_visible()
        if path == "url":
            expect(page.locator("#result h2")).to_contain_text("Medium")
    nav("analytics")
    expect(page.locator(".stats strong")).to_have_text(["4", "2", "0", "2"])
    page.select_option("select", "30")
    page.wait_for_function(
        "Chart.getChart(document.querySelector('canvas')).data.labels.length===30"
    )
    page.click("#theme")
    expect(page.locator("html")).to_have_class("light")
    shot("analytics")
    nav("history")
    expect(page.locator("html")).to_have_class("light")
    expect(page.locator(".record")).to_have_count(4)
    page.locator(".record button").first.click()
    expect(page.locator(".record")).to_have_count(3)
    page.once("dialog", lambda dialog: dialog.dismiss())
    page.click("#clear")
    expect(page.locator(".record")).to_have_count(3)
    page.once("dialog", lambda dialog: dialog.accept())
    page.click("#clear")
    expect(page.locator("#records")).to_contain_text("No saved")
    nav("about")
    nav("")
    expect(page.locator("#records")).to_contain_text("No saved")
    assert not errors, errors
    page.close()
    print(width, "passed")


if __name__ == "__main__":
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=os.getenv("BROWSER_CHANNEL"))
        for width in (1360, 375, 768):
            check(browser, width)
        browser.close()
