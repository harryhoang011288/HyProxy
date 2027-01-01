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

    endpoint = "**/api/live?*"
    follower = False

    def live(route):
        response = route.fetch()
        data = response.json()
        if follower:
            data["sync"]["role"] = "follower"
        route.fulfill(response=response, json=data)

    original = saved()
    discard = page.get_by_role("dialog", name="Discard unsaved changes?", exact=True)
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
        navigate("Sites")
        expect(discard).to_be_visible()
        change(7)
        # Refresh behind the modal. Staying must keep both the draft and the conflict.
        expect(page.locator("#settings-section-log .section-conflict")).to_contain_text("Saved 7 · Draft 21")
        discard.get_by_role("button", name="Stay").click()
        expect(retention(page)).to_be_focused()
        expect(log(page)).to_contain_text("Saved 7 · Draft 21")
        expect(retention(page)).to_have_value("21")
        save = log(page).get_by_role("button", name="Save")
        expect(save).to_be_disabled()
        # A hidden conflict on a follower is still unresolved. The old value (14)
        # now differs from what is saved (7), even after a second live refresh.
        retention(page).fill("14")
        follower = True
        page.route(endpoint, live)
        try:
            refresh()
            expect(retention(page)).to_be_disabled()
            with page.expect_response(endpoint):
                refresh()
            follower = False
            refresh()
            expect(retention(page)).to_be_enabled()
            expect(retention(page)).to_have_value("14")
            expect(save).to_be_disabled()
        finally:
            page.unroute(endpoint, live)
        retention(page).fill("21")
        log(page).get_by_role("button", name="Keep my draft").click()
        expect(save).to_be_enabled()
        expect(retention(page)).to_have_value("21")
        assert saved() == 7
        change(original)
        expect(log(page)).to_contain_text(f"Saved {original} · Draft 21")
        log(page).get_by_role("button", name="Use latest values").click()
        expect(retention(page)).to_have_value(str(original))
        # The other tab saved successfully and can navigate without another decision.
        other.bring_to_front()
        other.get_by_role("navigation").get_by_role("link", name="Sites", exact=True).click()
        expect(other.get_by_role("heading", name="Sites", exact=True)).to_be_focused()
    finally:
        other.close()

    # A follower can inspect shared details, check access and manage local accounts.
    follower = True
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

        # A role change makes the draft read-only. Stay focuses its section instead of a disabled field.
        follower = False
        refresh()
        expect(retention(page)).to_be_enabled()
        retention(page).fill("24")
        follower = True
        refresh()
        expect(retention(page)).to_be_disabled()
        navigate("Accounts")
        discard.get_by_role("button", name="Stay").click()
        expect(page.get_by_role("heading", name="Traffic log", exact=True)).to_be_focused()
        expect(retention(page)).to_have_value("24")
        expect(retention(page)).to_be_disabled()
        navigate("Accounts")
        discard.get_by_role("button", name="Discard", exact=True).click()
        page.get_by_role("button", name="Add account").click()
        expect(editor.get_by_role("button", name="Save")).to_be_enabled()
        page.keyboard.press("Escape")
    finally:
        page.unroute(endpoint, live)
        refresh()
    expect(page.locator(".follower")).to_be_hidden()
    navigate("Sites")
    expect(page.get_by_role("button", name="Edit Intranet")).to_be_visible()


def check_import_selection(page, settings):
    # Hold an actual comparison until the operator has selected a different file.
    before = settings.read_bytes()
    picker = page.get_by_label("Configuration file", exact=True)
    submit = page.get_by_role("button", name="Import JSON", exact=True)
    section = page.locator("section").filter(has=submit)
    pending = []

    def preview(route):
        pending.append(route)

    def choose(name, content):
        picker.set_input_files({"name": name, "mimeType": "application/json", "buffer": content})

    page.route("**/api/config/import/preview", preview, times=1)
    choose("original.json", before)
    with page.expect_request("**/api/config/import/preview"):
        submit.click()
    expect(submit).to_be_disabled()
    choose("replacement.json", b'{"log":{"keepDays":17}}')
    route = pending[0]
    response = route.fetch()
    assert response.ok
    route.fulfill(response=response)
    expect(section.get_by_role("alert")).to_contain_text("File changed")
    expect(page.get_by_role("dialog")).to_have_count(0)
    choose("damaged.json", b'{"sites":[{"name":"caf\xe9"}]}')
    submit.click()
    expect(section.get_by_role("alert")).to_contain_text("UTF-8")

    # Valid JSON below the file cap can exceed the transport limit once the newlines are escaped.
    sent = []

    def unexpected(route):
        sent.append(route.request)
        route.abort()

    page.route("**/api/config/import/preview", unexpected)
    choose("large.json", b"{}" + b"\n" * (3 * 1024 * 1024))
    submit.click()
    expect(section.get_by_role("alert")).to_contain_text("request exceeds 5 MiB")
    assert not sent
    page.unroute("**/api/config/import/preview", unexpected)
    assert settings.read_bytes() == before
