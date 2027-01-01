"""Keyboard access and draft preservation across sections, pages and browser history."""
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
    desktop = page.viewport_size
    page.set_viewport_size({"width": 320, "height": 700})
    section("inspection", "WAF inspection health")
    section("history", "Configuration history")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    prompt = page.get_by_role("dialog", name="Discard unsaved changes?", exact=True)
    stay = prompt.get_by_role("button", name="Stay", exact=True)
    discard = prompt.get_by_role("button", name="Discard", exact=True)
    sites = navigation.get_by_role("link", name="Sites", exact=True)
    sites_title = page.get_by_role("heading", name="Sites", exact=True)
    settings_title = page.get_by_role("heading", name="Settings", exact=True)

    # A narrow-menu link prompts before changing the address. Enter keeps the edit by default.
    section_url = page.url
    page.get_by_role("button", name="Pages", exact=True).press("Enter")
    sites.press("Enter")
    expect(stay).to_be_focused()
    expect(page).to_have_url(section_url)
    assert prompt.evaluate("el => el.scrollWidth <= el.clientWidth")
    page.keyboard.press("Enter")
    expect(keep).to_be_focused()
    expect(keep).to_have_value("27")
    keep.fill(previous)
    page.set_viewport_size(desktop)

    # A partial number reads as empty, just like an intentionally disabled HTTPS port.
    https = page.get_by_label("HTTPS port", exact=True)
    expect(https).to_have_value("")
    https.press("-")
    assert https.evaluate("field => field.validity.badInput")
    page.locator(".notices").get_by_role("link", name="Go to Access", exact=True).click()
    expect(stay).to_be_focused()
    page.keyboard.press("Escape")
    expect(https).to_be_focused()
    assert https.evaluate("field => field.validity.badInput")
    expect(page).to_have_url(section_url)
    https.fill("8443")
    https.clear()
    sites.press("Enter")  # Reverting both edits removes the prompt.
    expect(sites_title).to_be_focused()

    # Stay must restore both the address and the history position for a second Back.
    navigation.get_by_role("link", name="Settings", exact=True).click()
    expect(settings_title).to_be_focused()
    settings_url = page.url
    keep.fill("23")
    page.go_back()
    stay.click()
    expect(page).to_have_url(settings_url)
    expect(keep).to_be_focused()
    expect(keep).to_have_value("23")
    page.go_back()
    discard.click()
    expect(sites_title).to_be_focused()
    page.go_forward()
    expect(settings_title).to_be_focused()
    expect(keep).to_have_value(previous)

    # Forward can also leave a dirty page. One decision covers both forms.
    sites.click()
    expect(sites_title).to_be_focused()
    page.go_back()
    expect(settings_title).to_be_focused()
    https.fill("8443")
    keep.fill("24")
    page.go_forward()
    discard.click()
    expect(sites_title).to_be_focused()
    page.go_back()
    expect(settings_title).to_be_focused()
    expect(https).to_have_value("")
    expect(keep).to_have_value(previous)
    sites.press("Enter")
    expect(sites_title).to_be_focused()
