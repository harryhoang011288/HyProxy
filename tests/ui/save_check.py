"""Exercise a held write and a committed edit whose response is lost."""
from playwright.sync_api import expect


def check_saves(page, password):
    page.get_by_role("navigation").get_by_role("link", name="Access", exact=True).click()
    edit = page.get_by_role("button", name="Edit Office only", exact=True)
    editor = page.locator("dialog.shared-editor")
    name = editor.get_by_label("Name", exact=True)
    save = editor.get_by_role("button", name="Save", exact=True)
    verify = editor.get_by_role("button", name="Check saved settings")
    held = []

    def blocked():
        return page.evaluate("!window.dispatchEvent(new Event('beforeunload', {cancelable:true}))")

    def intercept(route):
        if route.request.method == "GET":
            route.continue_()
        else:
            held.append(route)

    page.route("**/api/config", intercept)
    try:
        edit.click()
        assert not blocked()
        name.fill("Unconfirmed")
        assert blocked()
        save.click()
        expect(verify).to_be_focused(timeout=12000)
        assert editor.locator("form").evaluate("form => form.inert")
        verify.click()
        expect(editor.locator(".save-status")).to_contain_text("previous version")
        page.once("dialog", lambda prompt: prompt.accept())
        editor.get_by_role("button", name="Leave editor").click()
        expect(editor).to_have_count(0)
        assert not blocked()
        assert len(held) == 1
        late = held.pop()
        edit.click()
        name.fill("Confirmed")
        late.fulfill(json={"config": late.request.post_data_json["config"], "version": "late"})
        expect(name).to_have_value("Confirmed")
        assert page.evaluate("async () => (await import('./state.js')).state.version !== 'late'")

        # Commit through the real API, then suppress the reply. An independent GET
        # can confirm the exact draft even if a live poll already saw this version.
        with page.expect_request(lambda r: r.method == "PUT" and r.url.endswith("/api/config")):
            save.click()
        request = held[0]
        response = request.fetch()
        assert response.ok
        request.abort()
        verify.click()
        expect(editor).to_have_count(0)
        expect(page.get_by_role("button", name="Edit Confirmed", exact=True)).to_be_visible()
        assert len(held) == 1
        assert not blocked()
    finally:
        page.unroute("**/api/config", intercept)

    page.get_by_role("button", name="Edit Confirmed", exact=True).click()
    name.fill("Office only")
    save.click()
    expect(editor).to_have_count(0)
    expect(edit).to_be_visible()

    # An opaque server failure is uncertain. A role change can prevent confirmation,
    # and ending the session must discard both the panel and the old draft.
    def fail(route):
        route.fulfill(status=503, json={})

    def follower(route):
        live = route.fetch().json()
        live["sync"]["role"] = "follower"
        route.fulfill(json=live)

    edit.click()
    name.fill("Interrupted")
    page.route("**/api/config", fail, times=1)
    save.click()
    expect(verify).to_be_visible()
    endpoint = "**/api/live?*"
    page.route(endpoint, follower)
    try:
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(editor.locator(".editor-role")).to_be_visible()
        verify.click()
        expect(editor.locator(".save-status")).to_contain_text("follower")
        expect(name).to_have_value("Interrupted")
    finally:
        page.unroute(endpoint, follower)
    page.route(endpoint, lambda route: route.fulfill(status=401, json={}), times=1)
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(page.get_by_text("You have been signed out.", exact=False)).to_be_visible()
    expect(editor).to_have_count(0)
    assert not blocked()
    page.get_by_label("Password", exact=True).fill(password)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("navigation")).to_be_visible()
