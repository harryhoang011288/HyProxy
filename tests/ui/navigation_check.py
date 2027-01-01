"""Keyboard access and draft preservation across sections of the same page."""
from playwright.sync_api import expect


def check_sections(page):
    navigation = page.get_by_role("navigation")
    navigation.get_by_role("link", name="Settings").press("Enter")
    expect(page.get_by_role("heading", name="Settings", exact=True)).to_be_focused()
    jump = page.get_by_role("combobox", name="Jump to")
    go = page.get_by_role("button", name="Go", exact=True)

    def section(key, label):
        jump.select_option(key)
        go.press("Enter")
        expect(page.get_by_role("heading", name=label, exact=True)).to_be_focused()

    section("log", "Traffic log")
    keep = page.get_by_label("Keep files for this many days")
    previous = keep.input_value()
    keep.fill("27")
    section("routes", "Route status")
    page.go_back()
    expect(page.get_by_role("heading", name="Traffic log", exact=True)).to_be_focused()
    expect(jump).to_have_value("log")
    expect(keep).to_have_value("27")
    keep.focus()
    for _ in range(2):
        with page.expect_response("**/api/live?*"):
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(keep).to_be_focused()
    expect(keep).to_have_value("27")
    keep.fill(previous)

    desktop = page.viewport_size
    page.set_viewport_size({"width": 320, "height": 700})
    section("inspection", "WAF inspection health")
    section("history", "Configuration history")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size(desktop)
    navigation.get_by_role("link", name="Sites").press("Enter")
    expect(page.get_by_role("heading", name="Sites", exact=True)).to_be_focused()
