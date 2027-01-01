"""Check live changes between dashboard sessions and role transitions."""
import json

from playwright.sync_api import expect


def check_editing(page, browser, url, password, settings):
    def navigate(name):
        page.get_by_role("navigation").get_by_role("link", name=name, exact=True).click()

    def refresh():
        page.bring_to_front()
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")

    def log(tab):
        return tab.locator("section").filter(has=tab.get_by_role("heading", name="Traffic log", exact=True))

    def retention(tab):
        return log(tab).get_by_label("Keep files for this many days")

    def saved():
        return json.loads(settings.read_text(encoding="utf-8"))["log"]["keepDays"]

    original = saved()
    navigate("Settings")
    other = browser.new_page()
    try:
        other.goto(url + "#settings")
        other.get_by_label("Password", exact=True).fill(password)
        other.get_by_role("button", name="Sign in").click()

        def change(days):
            other.bring_to_front()
            retention(other).fill(str(days))
            with other.expect_response(lambda reply: reply.request.method == "PUT" and reply.url.endswith("/api/config")):
                log(other).get_by_role("button", name="Save").click()
            assert saved() == days
            refresh()

        expect(retention(page)).to_have_value(str(original))
        change(14)
        expect(retention(page)).to_have_value("14")
        retention(page).fill("21")
        change(7)
        expect(log(page)).to_contain_text("Saved 7 · Draft 21")
        expect(retention(page)).to_have_value("21")
        save = log(page).get_by_role("button", name="Save")
        expect(save).to_be_disabled()
        log(page).get_by_role("button", name="Keep my draft").click()
        expect(save).to_be_enabled()
        expect(retention(page)).to_have_value("21")
        assert saved() == 7
        change(original)
        expect(log(page)).to_contain_text(f"Saved {original} · Draft 21")
        log(page).get_by_role("button", name="Use latest values").click()
        expect(retention(page)).to_have_value(str(original))
    finally:
        other.close()

    # A follower can inspect shared details, check access and manage local accounts.
    endpoint = "**/api/live?*"
    follower = True

    def live(route):
        response = route.fetch()
        data = response.json()
        if follower:
            data["sync"]["role"] = "follower"
        route.fulfill(response=response, json=data)

    navigate("Sites")
    page.get_by_role("button", name="Edit Intranet").click()
    editor = page.get_by_role("dialog")
    name = editor.get_by_label("Name", exact=True)
    name.fill("Local draft")
    page.route(endpoint, live)
    try:
        refresh()
        expect(name).to_be_disabled()
        expect(name).to_have_value("Local draft")
        expect(editor.get_by_role("button", name="Save")).to_have_count(0)
        follower = False
        refresh()
        expect(name).to_be_enabled()
        expect(name).to_have_value("Local draft")
        name.fill("Intranet")
        page.keyboard.press("Escape")
        follower = True
        refresh()
        expect(page.locator(".follower")).to_be_visible()
        expect(page.get_by_role("button", name="Add site")).to_have_count(0)
        page.get_by_role("button", name="View Intranet").click()
        expect(name).to_be_disabled()
        expect(editor.get_by_role("button", name="Save")).to_have_count(0)
        page.keyboard.press("Escape")
        navigate("Access")
        expect(page.get_by_role("button", name="Add rule")).to_have_count(0)
        expect(page.get_by_role("button", name="Check", exact=True)).to_be_enabled()
        page.get_by_role("button", name="View Office only").click()
        expect(editor.get_by_role("button", name="Save")).to_have_count(0)
        page.keyboard.press("Escape")
        navigate("Settings")
        expect(page.get_by_label("HTTP port", exact=True)).to_be_disabled()
        expect(retention(page)).to_be_disabled()
        expect(page.get_by_role("button", name="Import JSON")).to_have_count(0)
        expect(page.get_by_role("button", name="Export JSON")).to_be_enabled()
        expect(page.get_by_role("button", name="Change password")).to_be_enabled()
        navigate("Accounts")
        page.get_by_role("button", name="Add account").click()
        expect(editor.get_by_role("button", name="Save")).to_be_enabled()
        page.keyboard.press("Escape")
    finally:
        page.unroute(endpoint, live)
        refresh()
    expect(page.locator(".follower")).to_be_hidden()
    navigate("Sites")
    expect(page.get_by_role("button", name="Edit Intranet")).to_be_visible()
