"""Exercise canonical rule targets on a disposable three-site installation."""
import json

from playwright.sync_api import expect


def check_rule_targets(page, settings):
    navigation = page.get_by_role("navigation")
    navigation.get_by_role("link", name="Sites", exact=True).click()
    page.get_by_role("button", name="Edit Z", exact=True).click()
    editor = page.get_by_role("dialog", name="Edit Z")
    editor.get_by_text("More settings", exact=True).click()
    editor.get_by_label("Give up after this many seconds without data").fill("50")
    editor.get_by_role("button", name="Save", exact=True).click()
    expect(editor).to_have_count(0)
    saved = json.loads(settings.read_text(encoding="utf-8"))
    assert saved["sites"][2]["timeoutSeconds"] == 50
    assert saved["rules"][0]["sites"] == ["K"]

    navigation.get_by_role("link", name="Access", exact=True).click()
    page.get_by_role("button", name="Edit Office only", exact=True).click()
    editor = page.get_by_role("dialog", name="Edit Office only")
    expect(editor.get_by_role("checkbox", name="K", exact=True)).to_be_checked()
    expect(editor.get_by_role("checkbox", name="K", exact=True)).not_to_be_checked()
    editor.get_by_label("Name", exact=True).fill("Renamed")
    editor.get_by_role("button", name="Save", exact=True).click()
    expect(editor).to_have_count(0)
    page.reload()
    expect(page.get_by_role("button", name="Edit Renamed", exact=True)).to_be_visible()
    assert json.loads(settings.read_text(encoding="utf-8"))["rules"][0] == {**saved["rules"][0], "name": "Renamed"}

    check_rule_snapshots(page)
    check_rule_moves(page, settings)

    # A failed live poll must not leave stale row indexes after another editor deletes the first site.
    navigation.get_by_role("link", name="Sites", exact=True).click()
    page.get_by_role("button", name="Edit K", exact=True).click()
    editor = page.get_by_role("dialog", name="Edit K", exact=True)
    draft = editor.get_by_label("Name", exact=True)
    draft.fill("My draft")
    page.route("**/api/live?*", lambda route: route.abort())
    fresh = {**saved, "sites": saved["sites"][1:], "rules": []}

    def conflict(route):
        if route.request.method == "PUT":
            route.fulfill(status=409, json={})
        else:
            route.fulfill(json={"config": fresh, "version": "other"})

    page.route("**/api/config", conflict)
    editor.get_by_role("button", name="Save", exact=True).click()
    expect(editor.get_by_role("alert")).to_contain_text("changed somewhere else")
    expect(draft).to_have_value("My draft")
    page.once("dialog", lambda dialog: dialog.accept())
    editor.get_by_role("button", name="Cancel", exact=True).click()
    expect(editor).to_have_count(0)
    expect(page.get_by_role("button", name="Edit K", exact=True)).to_have_count(0)
    page.get_by_role("button", name="Edit K", exact=True).click()
    expect(page.get_by_role("dialog").get_by_label("Name", exact=True)).to_have_value("K")
    assert json.loads(settings.read_text(encoding="utf-8"))["sites"][0]["name"] == "K"


def check_rule_snapshots(page):
    # Count full-list conflict snapshots separately from drawWhenChanged's [rules, role] key.
    draws = page.evaluate("""async () => {
        const {state} = await import('./state.js');
        const access = await import('./access.js');
        const {config, live} = state;
        const stringify = JSON.stringify;
        const rules = Array.from({length: 100}, (_, i) => ({...config.rules[0], name: 'Rule ' + i}));
        const container = document.createElement('div');
        try {
            state.config = {...config, rules};
            const update = access.open(container);
            let snapshots = 0;
            JSON.stringify = (value, ...args) => {
                if (value === state.config.rules) snapshots++;
                return stringify(value, ...args);
            };
            function draw(role) {
                snapshots = 0;
                state.live = {...live, sync: {...live.sync, role}};
                update();
                return [snapshots, container.querySelectorAll('.rules h3').length,
                        container.querySelectorAll('.rules input').length];
            }
            const results = [draw('standalone'), draw('standalone'), draw('follower'), draw('publisher')];
            state.config = {...config, rules: []};
            return [...results, draw('standalone')];
        } finally {
            JSON.stringify = stringify;
            Object.assign(state, {config, live});
        }
    }""")
    assert draws == [[1, 100, 100], [0, 100, 100], [0, 100, 0], [1, 100, 100], [0, 0, 0]], draws


def check_rule_moves(page, settings):
    before = json.loads(settings.read_text(encoding="utf-8"))["rules"]
    rows = page.locator(".rules > li")
    moved = page.locator("section").filter(has=page.get_by_role("heading", name="Rules", exact=True)).get_by_role("status")

    def arrow(direction, position):
        return page.get_by_role("button", name=f"Move Repeated {direction}, position {position} of 4", exact=True)

    # Duplicate names must not select the wrong row. Keep the same direction through polling.
    arrow("up", 3).press("Enter")
    expect(moved).to_have_text("Moved Repeated to position 2 of 4.")
    expect(rows.nth(1)).to_contain_text("/two")
    expect(rows.nth(2)).to_contain_text("/one")
    expect(arrow("up", 2)).to_be_focused()
    with page.expect_response("**/api/live?*"):
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(arrow("up", 2)).to_be_focused()
    page.keyboard.press("Tab")
    expect(arrow("down", 2)).to_be_focused()
    page.keyboard.press("Enter")
    expect(arrow("down", 3)).to_be_focused()

    # Two identical entries can swap without changing the serialized list.
    page.keyboard.press("Enter")
    expect(moved).to_have_text("Moved Repeated to position 4 of 4.")
    expect(page.get_by_role("checkbox", name="On, Repeated, position 4 of 4")).to_be_focused()
    assert json.loads(settings.read_text(encoding="utf-8"))["rules"] == before

    pending = []
    page.route("**/api/config", pending.append, times=1)
    with page.expect_request("**/api/config"):
        arrow("up", 2).press("Enter")
    expect(arrow("up", 2)).to_be_disabled()
    expect(moved).to_be_empty()
    pending[0].abort()
    expect(arrow("up", 2)).to_be_enabled()
    expect(arrow("up", 2)).to_be_focused()
    expect(moved).to_be_empty()

    # Another writer reorders while a move is pending. Load their order without replaying the move.
    writes = []

    def conflict(route):
        if route.request.method == "PUT":
            writes.append(route.request.method)
            route.fulfill(status=409, json={})
        else:
            fresh = route.fetch().json()
            fresh["config"]["rules"].reverse()
            route.fulfill(json={**fresh, "version": "reordered"})

    def unavailable(route):
        route.abort()

    page.route("**/api/live?*", unavailable)
    page.route("**/api/config", conflict)
    try:
        arrow("up", 2).press("Enter")
        expect(page.locator(".toast")).to_contain_text("changed somewhere else")
        expect(rows.last).to_contain_text("Renamed")
        expect(moved).to_be_empty()
        assert writes == ["PUT"]
    finally:
        page.unroute("**/api/config", conflict)
        page.unroute("**/api/live?*", unavailable)
    page.reload()
    expect(rows.first).to_contain_text("Renamed")
