"""Exercise the embedded admin UI against an isolated loopback-only Release build."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import urlopen, Request

from playwright.sync_api import sync_playwright, expect

from admin_port_check import check_admin_port
from assets_check import check_assets
from audit_check import check_settings_audit
from details_check import check_details
from draft_check import check_draft
from editing_check import check_editing, check_import_selection
from rule_check import check_rule_targets
from save_check import check_saves
from events_check import check_events
from navigation_check import check_sections
from traffic_check import check_sample
from validation_check import check_validation


def ports():
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        return first.getsockname()[1], second.getsockname()[1]


def check_busy_port(page, public):
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        other = occupied.getsockname()[1]
        ports = page.locator("section").filter(has=page.get_by_role("heading", name="Ports", exact=True))
        http = ports.get_by_label("HTTP port", exact=True)
        save = ports.get_by_role("button", name="Save")
        http.fill(str(other))
        save.click()
        expect(ports).to_contain_text(f"Configured {other} · Active {public}")
        http.fill(str(public))
        save.click()
        expect(ports).to_contain_text(f"Configured {public} · Active {public}")


def check_server_tests(page):
    page.get_by_role("link", name="Sites", exact=True).click()
    page.get_by_role("button", name="Edit Intranet").click()
    editor = page.get_by_role("dialog", name="Edit Intranet")
    editor.get_by_text("More settings", exact=True).click()
    editor.get_by_role("button", name="Add server").click()
    rows = editor.locator(".server-row")
    first, second = rows.nth(0), rows.nth(1)
    second.get_by_label("Address of the server").fill("http://127.0.0.1:3")

    def start(row):
        pending = []
        page.route("**/api/test-server", pending.append, times=1)
        test = row.get_by_role("button", name="Test", exact=True)
        with page.expect_request("**/api/test-server"):
            test.click()
        expect(test).to_be_disabled()
        expect(row.get_by_role("status")).to_contain_text("Asking the server")
        return pending[0]

    def succeed(row):
        start(row).fulfill(json={"ok": True, "message": "Current result"})
        expect(row.get_by_role("status")).to_have_text("Current result")

    # An address edit invalidates only that row, including a reply still in flight.
    succeed(second)
    pending = start(first)
    assert pending.request.post_data_json["address"] == "http://127.0.0.1:1"
    first.get_by_label("Address of the server").fill("http://127.0.0.1:2")
    expect(first.get_by_role("status", include_hidden=True)).to_be_empty()
    pending.fulfill(json={"ok": True, "message": "Stale success"})
    expect(first.get_by_role("button", name="Test", exact=True)).to_be_enabled()
    expect(first.get_by_role("status", include_hidden=True)).to_be_empty()
    expect(second.get_by_role("status")).to_have_text("Current result")

    # Shared probe fields invalidate completed results and pending failures on every row.
    pending = start(first)
    editor.get_by_label("Page to check").fill("/new-check")
    expect(rows.get_by_role("status", include_hidden=True)).to_have_text(["", ""])
    pending.fulfill(status=503, json={"message": "Stale error"})
    expect(first.get_by_role("button", name="Test", exact=True)).to_be_enabled()
    expect(first.get_by_role("status", include_hidden=True)).to_be_empty()
    for change in (
        lambda: editor.get_by_label("Host names").fill("alias.example"),
        lambda: editor.get_by_label("Set request headers").fill("X-Test: changed"),
        lambda: editor.get_by_label("Tell the server which name").uncheck(),
        lambda: editor.get_by_label("Only a success").uncheck(),
    ):
        succeed(second)
        change()
        expect(second.get_by_role("status", include_hidden=True)).to_be_empty()
    page.once("dialog", lambda dialog: dialog.accept())
    editor.get_by_role("button", name="Cancel", exact=True).click()
    expect(editor).to_have_count(0)


def check_shared_rule(page, settings):
    page.get_by_role("link", name="Sites", exact=True).click()
    page.get_by_role("button", name="Edit Intranet").click()
    page.get_by_label("Address of the server").fill("http://127.0.0.1:2")
    save = page.get_by_role("button", name="Save", exact=True)
    save.click()
    warning = page.get_by_role("dialog", name="Update access rules?")
    expect(warning).to_contain_text('The block rule "Shared" no longer covers Intranet on http://127.0.0.1:1')
    warning.get_by_role("button", name="Cancel").click()
    expect(warning).to_have_count(0)
    assert json.loads(settings.read_text(encoding="utf-8"))["sites"][0]["servers"][0]["address"].endswith(":1")
    save.click()
    warning.get_by_role("button", name="Save changes").click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    page.reload()
    expect(page.get_by_text("http://127.0.0.1:2", exact=True)).to_be_visible()
    saved = json.loads(settings.read_text(encoding="utf-8"))
    assert saved["rules"][1]["servers"] == ["http://127.0.0.1:1"]


def check_rule_paths(page, settings):
    page.get_by_role("link", name="Access", exact=True).click()
    client = page.get_by_label("Client's IP address")
    address = page.get_by_label("Address", exact=True)
    check = page.get_by_role("button", name="Check", exact=True)
    answer = page.locator(".answer")

    def verify_decisions(name):
        client.fill("127.0.0.1")
        for path in ("/catalog,/weekly", "/items;/details"):
            address.fill("https://other.example" + path)
            check.click()
            expect(answer).to_contain_text(f'The rule "{name}" blocks it.')
        # Each fragment would be a valid, broader rule if punctuation split the path.
        for path in ("/catalog", "/weekly", "/items", "/details"):
            address.fill("https://other.example" + path)
            check.click()
            expect(answer).to_contain_text("Allowed.")
        client.clear()

    before = json.loads(settings.read_text(encoding="utf-8"))["rules"][1]
    verify_decisions("Shared")
    page.get_by_role("button", name="Edit Shared", exact=True).click()
    editor = page.get_by_role("dialog", name="Edit Shared")
    expect(editor.get_by_label("Paths", exact=True)).to_have_value("\n".join(before["paths"]))
    editor.get_by_label("Name", exact=True).fill("Shared paths")
    editor.get_by_role("button", name="Save", exact=True).click()
    expect(editor).to_have_count(0)
    assert json.loads(settings.read_text(encoding="utf-8"))["rules"][1] == {**before, "name": "Shared paths"}
    page.reload()
    verify_decisions("Shared paths")


def check_rule_toggle(page, settings):
    rule = page.locator(".rules > li").filter(has=page.get_by_role("heading", name="Shared paths"))
    on = rule.get_by_role("checkbox", name="On, Shared paths, position 2 of 2", exact=True)
    before = json.loads(settings.read_text(encoding="utf-8"))

    def disable():
        pending = []
        page.route("**/api/config", pending.append, times=1)
        with page.expect_request("**/api/config"):
            on.uncheck()
        expect(on).to_be_disabled()
        assert pending[0].request.method == "PUT"
        return pending[0]

    rejected = disable()
    with page.expect_response("**/api/live?*") as poll:
        rejected.fulfill(status=503, json={"message": "Rule save failed."})
    assert poll.value.ok
    expect(page.get_by_text("Rule save failed.", exact=True)).to_be_visible()
    expect(on).to_be_enabled()
    expect(on).to_be_checked()
    assert json.loads(settings.read_text(encoding="utf-8")) == before

    # Hold the periodic poll so only a fresh read after the lost acknowledgment can reconcile this write.
    held = []

    def hold_first_poll(route):
        if held:
            route.continue_()
        else:
            held.append(route)

    # Keep interception enabled until the pending poll is released.
    page.route("**/api/live?*", hold_first_poll)
    page.wait_for_event("request", predicate=lambda request: "/api/live?" in request.url)
    committed = disable()
    assert committed.fetch().ok
    with page.expect_response(lambda reply: reply.request.method == "GET" and reply.url.endswith("/api/config")):
        committed.fulfill(status=200, content_type="application/json", body='{"config":')
    expect(on).to_be_enabled()
    expect(on).not_to_be_checked()
    assert not json.loads(settings.read_text(encoding="utf-8"))["rules"][1]["enabled"]
    with page.expect_response("**/api/live?*"):
        held[0].continue_()
    page.unroute("**/api/live?*", hold_first_poll)
    with page.expect_response(lambda reply: reply.request.method == "PUT" and reply.url.endswith("/api/config")):
        on.check()
    expect(on).to_be_enabled()
    assert json.loads(settings.read_text(encoding="utf-8")) == before


def check_country_blocks(page, settings):
    page.get_by_role("link", name="Access", exact=True).click()
    unrestricted = page.get_by_text("No country restrictions.", exact=True)
    expect(unrestricted).to_be_visible()
    # These addresses exercise only the offline preview, never the network.
    for ip in ("8.8.8.8", "1.0.0.1"):
        page.get_by_label("Allow an address or range").fill(ip)
        page.get_by_role("button", name="Allow", exact=True).click()
        expect(page.get_by_role("button", name=f"Remove {ip}")).to_be_visible()
    before = json.loads(settings.read_text(encoding="utf-8"))
    advanced = page.get_by_role("button", name="Trusted countries")
    editor = page.get_by_role("dialog", name="Trusted countries")
    required = editor.get_by_role("checkbox", name="Only allow trusted countries", exact=True)
    search = editor.get_by_role("searchbox", name="Find a country")
    us = editor.get_by_role("checkbox", name="United States (US)")
    save = editor.get_by_role("button", name="Save", exact=True)
    advanced.click()
    expect(editor).to_contain_text("IP database updated")
    expect(required).not_to_be_checked()
    required.check()
    expect(editor).to_contain_text("including private and loopback IP addresses")
    save.click()
    expect(editor).to_contain_text("Select at least one trusted country.")
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    search.fill("us")
    search.press("Enter")
    page.keyboard.press("Space")
    expect(us).to_be_checked()
    search.fill("Canada")
    editor.get_by_role("checkbox", name="Canada (CA)").check()
    expect(editor).to_contain_text("2 countries selected")
    editor.get_by_role("button", name="Remove Canada (CA)").click()
    # Hold the write open. The drawer must keep the exact submitted selection until the response.
    pending = []

    def hold_write(route):
        if route.request.method == "PUT":
            pending.append(route)
        else:
            route.continue_()

    page.route("**/api/config", hold_write)
    with page.expect_request(lambda request: request.method == "PUT" and request.url.endswith("/api/config")):
        save.click()
    expect(page.locator("dialog.editor form[inert]")).to_have_count(1)
    page.keyboard.press("Escape")
    expect(page.locator("dialog.editor[open]")).to_have_count(1)
    pending[0].fulfill(status=500, json={"notSaved": True, "message": "Save temporarily unavailable."})
    page.unroute("**/api/config", hold_write)
    expect(editor).to_contain_text("Save temporarily unavailable.")
    expect(editor).to_contain_text("1 country selected")
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    save.click()
    expect(editor).to_have_count(0)
    page.reload()
    restricted = page.get_by_role("heading", name="Trusted countries only")
    expect(restricted).to_be_visible()
    expect(page.get_by_text("United States (US)", exact=True)).to_be_visible()
    enabled = {**before, "requireTrustedCountry": True, "trustedCountries": ["US"]}
    assert json.loads(settings.read_text(encoding="utf-8")) == enabled

    address = page.get_by_label("Address", exact=True)
    client = page.get_by_label("Client's IP address")
    check = page.get_by_role("button", name="Check", exact=True)
    answer = page.locator(".answer")
    address.fill("https://other.example/")
    client.fill("127.0.0.1")
    check.click()
    expect(answer).to_contain_text("no known country")
    client.fill("8.8.8.8")
    check.click()
    expect(answer).to_contain_text("Allowed.")
    expect(answer).to_contain_text("United States (US)")
    address.fill("https://intranet.example/")
    check.click()
    expect(answer).to_contain_text('The rule "Office only" blocks it.')
    address.fill("https://other.example/")
    client.fill("1.0.0.1")
    check.click()
    expect(answer).to_contain_text("Country AU is outside the trusted list")

    # A failed live poll cannot keep a stale country summary or preview after a successful write.
    def failed_poll(route):
        route.fulfill(status=503, json={"message": "Status temporarily unavailable."})

    page.route("**/api/live?*", failed_poll)
    advanced.click()
    expect(required).to_be_checked()
    required.uncheck()
    save.click()
    expect(unrestricted).to_be_visible()
    expect(answer).to_contain_text("Allowed.")
    expect(page.locator(".freshness")).to_contain_text("Status temporarily unavailable.")
    page.unroute("**/api/live?*", failed_poll)
    assert json.loads(settings.read_text(encoding="utf-8")) == {**enabled, "requireTrustedCountry": False}
    page.reload()
    advanced.click()
    expect(required).not_to_be_checked()
    required.check()
    expect(us).to_be_checked()
    save.click()
    expect(restricted).to_be_visible()
    assert json.loads(settings.read_text(encoding="utf-8")) == enabled

    # Opening an older export must show lost protections before committing anything.
    page.get_by_role("link", name="Settings", exact=True).click()
    older = {key: value for key, value in before.items() if key not in ("trustedCountries", "requireTrustedCountry")}
    page.get_by_label("Configuration file").set_input_files({
        "name": "earlier.json", "mimeType": "application/json", "buffer": json.dumps(older).encode(),
    })
    page.get_by_role("button", name="Import JSON").click()
    review = page.get_by_role("dialog", name="Replace active settings?")
    expect(review).to_contain_text("Global trusted countries")
    expect(review).to_contain_text("Current · US")
    expect(review).to_contain_text("Proposed · Off")
    review.get_by_role("button", name="Cancel").click()
    assert json.loads(settings.read_text(encoding="utf-8")) == enabled
    page.get_by_role("link", name="Access", exact=True).click()
    advanced.click()
    editor.get_by_role("button", name="Clear all").click()
    save.click()
    expect(editor).to_contain_text("Select at least one trusted country.")
    assert json.loads(settings.read_text(encoding="utf-8")) == enabled
    required.uncheck()
    save.click()
    expect(unrestricted).to_be_visible()
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    page.get_by_role("link", name="Sites", exact=True).click()


def check_site_countries(page, settings):
    before = json.loads(settings.read_text(encoding="utf-8"))
    editor = page.get_by_role("dialog", name="Edit Other", exact=True)
    required = editor.get_by_role("checkbox", name="Only allow trusted countries", exact=True)
    australia = editor.get_by_role("checkbox", name="Australia (AU)", exact=True)
    save = editor.get_by_role("button", name="Save", exact=True)

    def edit_countries():
        page.get_by_role("button", name="Edit Other", exact=True).click()
        section = editor.locator("details", has=page.locator("summary", has_text="Trusted countries"))
        if section.get_attribute("open") is None:
            section.locator("summary").click()

    edit_countries()
    expect(required).not_to_be_checked()
    required.check()
    save.click()
    expect(editor.locator("details[open]")).to_contain_text("Select at least one trusted country.")
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    editor.get_by_role("searchbox", name="Find a country").fill("Australia")
    australia.check()

    # The saved site is unrestricted. Preview the proposed list and a new host without publishing either.
    preview = editor.locator("details", has=page.locator("summary", has_text="Test access"))
    test = preview.get_by_role("button", name="Test access", exact=True)
    test_client = preview.get_by_label("Client's IP address")
    test_url = preview.get_by_label("Site URL")
    result = preview.locator(".answer")
    preview.locator("summary").click()
    expect(test_url).to_have_value("https://other.example/")
    hosts = editor.get_by_label("Host names", exact=True)
    hosts.fill("draft.example")
    expect(test_url).to_have_value("https://draft.example/")
    test_client.fill("8.8.8.8")
    test.click()
    expect(result).to_contain_text('Country US is outside the trusted list for site "Other"')
    test_client.fill("1.0.0.1")
    test.click()
    expect(result).to_contain_text("Allowed.")
    expect(result).to_contain_text("Australia (AU)")
    hosts.fill("other.example")
    expect(result).to_be_empty()
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    save.click()
    expect(editor).to_have_count(0)
    page.reload()
    intranet, other = before["sites"]
    restricted = {**other, "requireTrustedCountry": True, "trustedCountries": ["AU"]}
    site_only = {**before, "sites": [intranet, restricted]}
    assert json.loads(settings.read_text(encoding="utf-8")) == site_only
    other_card = page.locator("section").filter(has=page.get_by_role("heading", name="Other", exact=True))
    intranet_card = page.locator("section").filter(has=page.get_by_role("heading", name="Intranet", exact=True))
    expect(other_card.locator(".country-summary")).to_have_text("Australia (AU)")
    expect(intranet_card.locator(".country-summary")).to_have_count(0)

    # The site name belongs in the country denial, but it isn't an access rule.
    public = before["listen"]["httpPort"]
    try:
        urlopen(Request(f"http://127.0.0.1:{public}/", headers={"Host": "other.example"}), timeout=5)
    except HTTPError as failure:
        assert failure.code == 403
    else:
        raise AssertionError("The site's country check should deny a loopback client")
    page.get_by_role("link", name="Traffic", exact=True).click()
    row = page.get_by_role("row").filter(has_text="GET other.example/")
    expect(row).to_contain_text("no known country")
    expect(row).not_to_contain_text("By the rule")
    expect(row).to_contain_text("Site country list")
    page.locator(".request-tools summary").click()
    page.get_by_label("Website", exact=True).select_option("site:Other")
    page.get_by_label("Country", exact=True).select_option("unknown")
    reason = page.get_by_label("Denial reason", exact=True)
    reason.select_option("accessRule")
    expect(row).to_have_count(0)
    reason.select_option("siteCountry")
    expect(row).to_be_visible()
    page.locator(".country-totals summary").click()
    totals = page.get_by_role("table", name="Traffic by country")
    expect(totals.get_by_role("row").filter(has_text="Unknown")).to_be_visible()
    page.get_by_role("radio", name="24 hours").check()
    expect(page.get_by_text("All websites · Last 24 hours")).to_be_visible()
    expect(totals).to_contain_text("Unknown")

    # Both IPs are on the address list from the global test. Only Other requires Australia.
    page.get_by_role("link", name="Access", exact=True).click()
    expect(page.get_by_text("No global country restriction.", exact=True)).to_be_visible()
    address = page.get_by_label("Address", exact=True)
    client = page.get_by_label("Client's IP address")
    check = page.get_by_role("button", name="Check", exact=True)
    answer = page.locator(".answer")
    address.fill("https://other.example/")
    client.fill("1.0.0.1")
    check.click()
    expect(answer).to_contain_text("Allowed.")
    client.fill("8.8.8.8")
    check.click()
    expect(answer).to_contain_text("Blocked.")
    expect(answer).to_contain_text("United States (US)")
    expect(answer).to_contain_text('for site "Other"')
    address.fill("https://intranet.example/")
    check.click()
    expect(answer).to_contain_text('The rule "Office only" blocks it.')

    # A global edit can close a site's last remaining country. Check both editors warn.
    advanced = page.get_by_role("button", name="Trusted countries")
    global_editor = page.get_by_role("dialog", name="Trusted countries")
    global_required = global_editor.get_by_role("checkbox", name="Only allow trusted countries", exact=True)
    global_save = global_editor.get_by_role("button", name="Save", exact=True)
    advanced.click()
    global_required.check()
    global_editor.get_by_role("checkbox", name="United States (US)").check()
    expect(global_editor).to_contain_text("No country will pass both checks for Other.")
    global_save.click()
    confirm = page.get_by_role("dialog", name="Make sites inaccessible?", exact=True)
    expect(confirm).to_contain_text("Other")
    confirm.get_by_role("button", name="Cancel", exact=True).click()
    expect(confirm).to_have_count(0)
    expect(global_editor).to_be_visible()
    expect(global_editor.get_by_role("checkbox", name="United States (US)")).to_be_checked()
    assert json.loads(settings.read_text(encoding="utf-8")) == site_only
    global_save.click()
    confirm.get_by_role("button", name="Save anyway", exact=True).click()
    expect(global_editor).to_have_count(0)
    page.reload()
    page.get_by_role("link", name="Sites", exact=True).click()
    notices = page.locator(".notices")
    expect(notices).to_contain_text("Other is inaccessible")
    expect(other_card).to_contain_text("No country passes both checks. This site is inaccessible.")
    expect(intranet_card.locator(".country-summary")).to_have_text("United States (US)")
    expect(intranet_card).to_contain_text("Global list")

    # Add the US to Other's draft. The two lists should then admit the US only.
    edit_countries()
    expect(required).to_be_checked()
    expect(australia).to_be_checked()
    expect(editor).to_contain_text("No country passes both checks.")
    preview.locator("summary").click()
    test_client.fill("8.8.8.8")
    test.click()
    expect(result).to_contain_text('Country US is outside the trusted list for site "Other"')
    editor.get_by_role("checkbox", name="United States (US)").check()
    expect(result).to_be_empty()
    expect(editor).not_to_contain_text("No country passes both checks.")
    test.click()
    expect(result).to_contain_text("Allowed.")
    test_client.fill("1.0.0.1")
    test.click()
    expect(result).to_contain_text("Country AU is outside the trusted list.")
    save.click()
    expect(editor).to_have_count(0)
    expect(other_card.locator(".country-summary")).to_have_text("United States (US)")
    expect(other_card).to_contain_text("Global and site lists")
    expect(notices).not_to_contain_text("Other is inaccessible")
    edit_countries()
    editor.get_by_role("button", name="Clear all").click()
    required.uncheck()
    save.click()
    expect(editor).to_have_count(0)
    page.get_by_role("link", name="Access", exact=True).click()
    advanced.click()
    global_editor.get_by_role("button", name="Clear all").click()
    global_required.uncheck()
    global_save.click()
    expect(global_editor).to_have_count(0)
    assert json.loads(settings.read_text(encoding="utf-8")) == before
    page.get_by_role("link", name="Sites", exact=True).click()


def check_waf(page, settings):
    def saved():
        return json.loads(settings.read_text(encoding="utf-8"))

    def save(editor):
        editor.get_by_role("button", name="Save", exact=True).click()
        expect(editor).to_have_count(0)

    before = saved()
    navigation = page.get_by_role("navigation")
    navigation.get_by_role("link", name="Settings").click()
    page.get_by_role("button", name="Edit global WAF").click()
    editor = page.get_by_role("dialog", name="Edit global WAF")
    expect(editor.get_by_label("WAF mode")).to_have_value("detect")
    editor.get_by_label("Allowed HTTP methods").fill("GET\nHEAD")
    paths = editor.get_by_label("Blocked paths")
    paths.fill("missing-slash")
    editor.get_by_role("button", name="Save", exact=True).click()
    expect(paths).to_have_attribute("aria-invalid", "true")
    assert saved() == before
    paths.fill("/reports,archive")
    editor.get_by_label("Blocked query names").fill("debug")
    editor.get_by_label("Blocked header names").fill("X-Debug")
    editor.get_by_label("URL bytes").fill("8192")
    editor.get_by_label("Header bytes").fill("65536")
    editor.get_by_label("Body bytes").fill("16777216")
    save(editor)
    policy = {"mode": "detect", "allowedMethods": ["GET", "HEAD"], "blockedPaths": ["/reports,archive"],
              "blockedQueryNames": ["debug"], "blockedHeaderNames": ["X-Debug"],
              "maxUrlBytes": 8192, "maxHeaderBytes": 65536, "maxBodyBytes": 16777216}
    assert saved() == {**before, "waf": policy}
    page.reload()
    expect(page.get_by_text("Global policy · Detect only")).to_be_visible()
    navigation.get_by_role("link", name="Accounts").click()
    entry = page.locator("details").filter(has_text="Global WAF")
    entry.locator("summary", has_text="WAF changes").click()
    expect(entry.get_by_text("Global WAF", exact=True)).to_be_visible()

    def request(expected, target="/private-marker?debug=private-value"):
        url = f'http://127.0.0.1:{before["listen"]["httpPort"]}{target}'
        try:
            urlopen(Request(url, headers={"Host": "other.example"}), timeout=10)
        except HTTPError as error:
            assert error.code == expected
        else:
            raise AssertionError("Expected a WAF block or the fixture's unavailable server")

    # The unavailable server still produces a 502 in detection mode. The WAF itself returns 403.
    request(502)
    sites = navigation.get_by_role("link", name="Sites", exact=True)
    sites.click()
    site = page.get_by_role("dialog", name="Edit Other", exact=True)

    def edit_site():
        page.get_by_role("button", name="Edit Other", exact=True).click()
        site.locator("summary", has_text="Web application firewall").click()

    edit_site()
    source = site.get_by_label("WAF policy", exact=True)
    mode = site.get_by_label("WAF mode", exact=True)
    expect(source).to_have_value("inherit")
    source.select_option("site")
    expect(mode).to_have_value("detect")
    expect(site.get_by_label("Blocked paths")).to_have_value("/reports,archive")
    mode.select_option("block")
    site.locator("summary", has_text="Test access").click()
    expect(site.get_by_text("does not evaluate WAF checks", exact=False)).to_be_visible()
    save(site)
    assert saved()["sites"][1]["waf"] == {**policy, "mode": "block"}
    request(403)
    navigation.get_by_role("link", name="Traffic", exact=True).click()
    kind = page.get_by_label("Which requests")
    kind.select_option("wafDetect")
    rows = page.locator(".requests tbody tr")
    expect(rows).to_have_count(1)
    rows.locator("summary").click()
    expect(rows).to_contain_text("WAF detection · Query parameter name (queryName)")
    expect(rows).to_contain_text("Request details hidden")
    expect(rows).to_contain_text("Failed (502)")
    expect(rows).not_to_contain_text("private-")
    kind.select_option("wafBlock")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("WAF block · Query parameter name (queryName)")
    expect(rows).not_to_contain_text("private-")
    kind.select_option("all")
    page.locator(".request-tools summary").click()
    page.get_by_label("Denial reason").select_option("waf")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("Blocked")

    sites.click()
    edit_site()
    mode.select_option("off")
    save(site)
    page.reload()
    expect(page.get_by_text("Site policy · Off", exact=True)).to_be_visible()
    assert saved()["sites"][1]["waf"] == {**policy, "mode": "off"}
    edit_site()
    source.select_option("inherit")
    save(site)
    assert saved() == {**before, "waf": policy}

    # Opt in separately so the basic policy above also exercises installs without advanced settings.
    navigation.get_by_role("link", name="Settings").click()
    page.get_by_role("button", name="Edit global WAF").click()
    advanced = editor.get_by_role("checkbox", name="Enable advanced inspection", exact=True)
    expect(advanced).not_to_be_checked()
    advanced.check()
    core = editor.get_by_role("checkbox", name="Use bundled OWASP CRS signatures")
    expect(core).to_be_checked()
    core.uncheck()
    budget = editor.get_by_label("Body inspection budget")
    expect(budget).to_have_value("65536")
    budget.fill("0")
    expect(editor.get_by_label("Blocking threshold")).to_have_value("5")
    add = editor.get_by_role("button", name="Add rule", exact=True)
    add.click()
    add.click()
    rule = editor.get_by_role("group", name="Custom rule 1", exact=True)
    rule.get_by_role("button", name="Remove rule").click()
    rule.get_by_label("Rule ID", exact=True).fill("ReportTag")
    rule.get_by_label("Contains").fill("monthly-marker")
    rule.get_by_label("Path prefix").fill("/reports")
    rule.get_by_label("HTTP method").fill("GET")
    rule.get_by_label("Score").fill("4")
    target = rule.get_by_label("Inspect", exact=True)
    target.select_option("path")
    expect(rule.get_by_label("Field name")).to_be_hidden()
    target.select_option("query")
    rule.get_by_label("Field name").fill("category")
    editor.get_by_role("button", name="Add exclusion").click()
    excluded = editor.get_by_label("Excluded rule ID")
    excluded.fill("UnknownRule")
    editor.get_by_label("Excluded path prefix").fill("/reports/sample")
    editor.get_by_label("WAF mode").select_option("block")
    editor.get_by_role("button", name="Save", exact=True).click()
    expect(excluded).to_have_attribute("aria-invalid", "true")
    assert saved() == {**before, "waf": policy}
    excluded.fill("ReportTag")
    save(editor)
    scored = {"coreRuleSet": False, "inspectionBytes": 0, "threshold": 5,
              "rules": [{"id": "ReportTag", "target": "query", "name": "category", "contains": "monthly-marker",
                         "score": 4, "path": "/reports", "method": "GET"}],
              "exclusions": [{"ruleId": "ReportTag", "path": "/reports/sample"}]}
    assert saved()["waf"] == {**policy, "mode": "block", "advanced": scored}
    page.reload()
    expect(page.get_by_text("Global policy · Block · Advanced")).to_be_visible()
    request(502, "/reports?category=monthly-marker")
    sites.click()
    edit_site()
    source.select_option("site")
    expect(mode).to_have_value("detect")
    expect(site.get_by_label("Contains")).to_have_value("monthly-marker")
    mode.select_option("block")
    site.get_by_label("Blocking threshold").fill("4")
    save(site)
    assert saved()["sites"][1]["waf"]["advanced"] == {**scored, "threshold": 4}
    assert saved()["waf"]["advanced"] == scored
    request(403, "/reports?category=monthly-marker")
    request(502, "/reports/sample?category=monthly-marker")
    navigation.get_by_role("link", name="Traffic", exact=True).click()
    page.get_by_label("Find requests").fill("custom.ReportTag")
    kind.select_option("wafDetect")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("WAF detection · custom.ReportTag · Score 4")
    expect(rows).not_to_contain_text("monthly-marker")
    kind.select_option("wafBlock")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("WAF block · custom.ReportTag · Score 4")
    expect(rows).not_to_contain_text("monthly-marker")

    # Export only the global protection section. Keep existing advanced and per-site policies intact.
    previous = saved()
    navigation.get_by_role("link", name="Settings").click()
    page.get_by_role("button", name="Edit global WAF").click()
    protection = editor.get_by_role("checkbox", name="Enable protection updates", exact=True)
    expect(protection).not_to_be_checked()
    protection.check()
    editor.get_by_label("Protection revision").fill("office-1")
    editor.get_by_label("Threat networks").fill("192.0.2.0/24")
    editor.get_by_label("Bot user agents").fill("Office, Example\nOtherBot")
    editor.get_by_role("checkbox", name="Match requests without a User-Agent").check()
    editor.get_by_role("button", name="Add patch").click()
    editor.get_by_label("Patch ID").fill("Reports")
    editor.get_by_label("Patch path prefix").fill("/reports/wait")
    editor.get_by_label("Patch method").fill("GET")
    editor.get_by_label("Expires in UTC").fill("2099-01-01T00:00:00Z")
    editor.get_by_role("checkbox", name="Temporarily block repeat clients").check()
    editor.get_by_label("Strikes", exact=True).fill("2")
    with page.expect_download() as download:
        editor.get_by_role("button", name="Export protection JSON").click()
    update = json.loads(download.value.path().read_text(encoding="utf-8"))
    assert update == {"revision": "office-1", "botAgents": ["Office, Example", "OtherBot"],
                      "threatNetworks": ["192.0.2.0/24"], "matchMissingAgent": True,
                      "patches": [{"id": "Reports", "path": "/reports/wait", "method": "GET",
                                   "expiresUtc": "2099-01-01T00:00:00+00:00"}],
                      "temporaryBlock": {"strikes": 2, "windowSeconds": 60, "durationSeconds": 300}}
    assert saved() == previous
    save(editor)
    current = {**previous, "waf": {**previous["waf"], "protection": update}}
    assert saved() == current
    page.reload()
    expect(page.get_by_text("Global policy · Block · Advanced · Protection office-1")).to_be_visible()

    sites.click()
    edit_site()
    site.get_by_role("checkbox", name="Enable protection updates", exact=True).check()
    revision = site.get_by_label("Protection revision")
    file = site.get_by_label("Protection JSON file")
    review_update = site.get_by_role("button", name="Review update")
    file.set_input_files({"name": "bad.json", "mimeType": "application/json",
                          "buffer": b'{"revision":"one","revision":"two"}'})
    review_update.click()
    expect(site).to_contain_text("duplicate keys")
    proposal = {**update, "revision": "office-2"}
    file.set_input_files({"name": "new.json", "mimeType": "application/json",
                          "buffer": json.dumps(proposal).encode()})
    review_update.click()
    compare = page.get_by_role("dialog", name="Review protection update")
    expect(compare).to_contain_text("Proposed · office-2")
    compare.get_by_role("button", name="Cancel").click()
    expect(revision).to_have_value("rev1")
    review_update.click()
    compare.get_by_role("button", name="Apply to draft").click()
    expect(revision).to_have_value("office-2")
    expect(site.get_by_label("Bot user agents")).to_have_value("Office, Example\nOtherBot")
    assert saved() == current
    save(site)
    assert saved()["sites"][1]["waf"] == {**previous["sites"][1]["waf"], "protection": proposal}
    request(403, "/reports/wait")
    request(403, "/reports/wait")
    request(403, "/ordinary")
    navigation.get_by_role("link", name="Traffic", exact=True).click()
    kind.select_option("wafBlock")
    search = page.get_by_label("Find requests")
    search.fill("patch.Reports")
    expect(rows).to_have_count(2)
    search.fill("temporaryBlock")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("Temporary IP block")

    navigation.get_by_role("link", name="Settings").click()
    page.get_by_label("Configuration file").set_input_files({
        "name": "before.json", "mimeType": "application/json", "buffer": json.dumps(before).encode(),
    })
    page.get_by_role("button", name="Import JSON").click()
    review = page.get_by_role("dialog", name="Replace active settings?")
    expect(review).to_contain_text("Global WAF")
    expect(review).to_contain_text("ReportTag")
    expect(review).not_to_contain_text("monthly-marker")
    with page.expect_event("load"):
        review.get_by_role("button", name="Replace settings").click()
    assert saved() == before
    sites.click()


def check_security_report(page):
    page.get_by_role("navigation").get_by_role("link", name="Traffic", exact=True).click()
    page.get_by_role("button", name="Security report").click()
    dialog = page.get_by_role("dialog", name="Security report")
    expect(dialog).to_contain_text("1 process ·")
    expect(dialog).to_contain_text("custom.ReportTag")
    dialog.get_by_text("Local policy outcomes", exact=True).click()
    outcomes = dialog.get_by_role("table", name="Local WAF policy outcomes")
    expect(outcomes).to_contain_text("custom.ReportTag")
    expect(outcomes).to_contain_text("Would block")
    expect(outcomes).not_to_contain_text("monthly-marker")
    with page.expect_download() as download:
        dialog.get_by_role("button", name="Download JSON").click()
    raw = download.value.path().read_bytes()
    report = json.loads(raw)
    assert report["version"] == 1 and b"monthly-marker" not in raw
    assert all(set(row) == {"site", "rule", "detections", "blocks"} for row in report["entries"])
    other = {**report, "source": "0" * 32, "entries": [
        {"site": "Another proxy", "rule": "path", "detections": 3, "blocks": 2},
    ]}
    files = dialog.get_by_label("Load reports")
    files.set_input_files([
        {"name": "duplicate.json", "mimeType": "application/json", "buffer": raw},
        {"name": "other.json", "mimeType": "application/json", "buffer": json.dumps(other).encode()},
    ])
    expect(dialog).to_contain_text("2 processes ·")
    expect(dialog).to_contain_text("Another proxy")
    files.set_input_files({"name": "invalid.json", "mimeType": "application/json", "buffer": b"{}"})
    expect(dialog.get_by_role("alert")).to_contain_text("Showing this proxy only")
    expect(dialog).not_to_contain_text("Another proxy")
    dialog.get_by_role("button", name="Close").click()
    expect(dialog).to_have_count(0)


def check_country_groups(page, settings):
    def saved():
        return json.loads(settings.read_text(encoding="utf-8"))

    def save_editor(editor):
        editor.get_by_role("button", name="Save", exact=True).click()
        expect(page.locator("dialog[open]")).to_have_count(0)

    before = saved()
    access = page.get_by_role("link", name="Access", exact=True)
    sites = page.get_by_role("link", name="Sites", exact=True)
    access.click()
    page.get_by_role("button", name="Add country group").click()
    group = page.get_by_role("dialog", name="Add country group")
    group.get_by_label("Group name").fill("Oceania")
    group.get_by_role("checkbox", name="Australia (AU)", exact=True).check()
    save_editor(group)
    created = {**before, "countryGroups": [{"name": "Oceania", "countries": ["AU"]}]}
    page.get_by_role("button", name="Delete group Oceania").click()
    page.get_by_role("dialog", name="Delete group Oceania?").get_by_role("button", name="Cancel").click()
    expect(page.locator("dialog[open]")).to_have_count(0)
    assert saved() == created

    page.get_by_role("link", name="Accounts", exact=True).click()
    audit = page.locator("details").filter(has_text="Country group · Oceania")
    summary = audit.locator("summary", has_text="Country changes")
    expect(summary).to_be_visible()
    expect(audit.get_by_text("After · AU", exact=True)).not_to_be_visible()
    summary.click()
    expect(audit.get_by_text("Before · Group absent", exact=True)).to_be_visible()
    expect(audit.get_by_text("After · AU", exact=True)).to_be_visible()

    access.click()
    page.get_by_role("button", name="Trusted countries").click()
    advanced = page.get_by_role("dialog", name="Trusted countries")
    advanced.get_by_role("checkbox", name="Only allow trusted countries", exact=True).check()
    advanced.get_by_role("checkbox", name="Oceania", exact=True).check()
    save_editor(advanced)
    global_only = {**created, "requireTrustedCountry": True, "trustedCountryGroups": ["Oceania"]}
    assert saved() == global_only
    expect(page.get_by_role("button", name="Delete group Oceania")).to_be_disabled()

    # Both sites get a group and a direct selection. Only the group's countries pass the global check.
    sites.click()
    apply = page.get_by_role("button", name="Apply access settings", exact=True)
    bulk = page.get_by_role("dialog", name="Apply access settings", exact=True)
    review = page.get_by_role("dialog", name="Review site changes", exact=True)
    save = bulk.get_by_role("button", name="Save", exact=True)
    confirm = review.get_by_role("button", name="Apply changes", exact=True)
    targets = bulk.get_by_role("group", name="Apply to sites")
    apply.click()
    targets.get_by_role("button", name="Select all").click()
    save.click()
    expect(bulk).to_contain_text("Select at least one trusted country or group.")
    oceania = bulk.get_by_role("checkbox", name="Oceania", exact=True)
    oceania.check()
    bulk.get_by_role("checkbox", name="Canada (CA)", exact=True).check()
    save.click()
    for site in before["sites"]:
        expect(review.get_by_role("heading", name=site["name"], exact=True)).to_be_visible()
    expect(review).to_contain_text("After · On — Groups · Oceania — Individual countries · CA")
    expect(review).to_contain_text("No changes to access rules.")
    review.get_by_role("button", name="Cancel").click()
    expect(oceania).to_be_checked()
    assert saved() == global_only
    save.click()
    confirm.click()
    expect(page.locator("dialog[open]")).to_have_count(0)
    assigned = [{**site, "requireTrustedCountry": True, "trustedCountryGroups": ["Oceania"],
                 "trustedCountries": ["CA"]} for site in before["sites"]]
    assert saved() == {**global_only, "sites": assigned}
    expect(page.locator(".country-summary")).to_have_text(["Australia (AU)"] * 2)

    # A dormant selection must follow a rename just like the active site and global selection.
    page.get_by_role("button", name="Edit Other", exact=True).click()
    other = page.get_by_role("dialog", name="Edit Other", exact=True)
    other.locator("summary", has_text="Trusted countries").click()
    expect(other.get_by_role("checkbox", name="Oceania", exact=True)).to_be_checked()
    other.get_by_role("checkbox", name="Only allow trusted countries", exact=True).uncheck()
    save_editor(other)
    access.click()
    page.get_by_role("button", name="Edit group Oceania").click()
    group = page.get_by_role("dialog", name="Edit group Oceania")
    group.get_by_label("Group name").fill("Pacific")
    group.get_by_role("checkbox", name="New Zealand (NZ)", exact=True).check()
    save_editor(group)
    pacific = [{**site, "trustedCountryGroups": ["Pacific"]} for site in assigned]
    renamed = {**global_only, "countryGroups": [{"name": "Pacific", "countries": ["AU", "NZ"]}],
               "trustedCountryGroups": ["Pacific"], "sites": [pacific[0], {**pacific[1], "requireTrustedCountry": False}]}
    assert saved() == renamed
    page.reload()
    expect(page.get_by_role("button", name="Delete group Pacific")).to_be_disabled()
    sites.click()
    expect(page.locator(".country-summary")).to_have_text(["Australia (AU), New Zealand (NZ)"] * 2)

    # Copying the policy must leave rules alone until the operator opts in.
    rules = bulk.get_by_role("checkbox", name="Also copy site rules", exact=True)

    def copy_intranet():
        apply.click()
        bulk.get_by_label("Copy from site").select_option("Intranet")
        expect(targets.get_by_role("checkbox", name="Intranet")).to_be_disabled()
        targets.get_by_role("checkbox", name="Other").check()
        expect(rules).not_to_be_checked()

    copy_intranet()
    save.click()
    expect(review).to_contain_text("Before · Off")
    expect(review).to_contain_text("After · On — Groups · Pacific")
    expect(review).to_contain_text("No changes to access rules.")
    confirm.click()
    expect(page.locator("dialog[open]")).to_have_count(0)
    copied = {**renamed, "sites": pacific}
    assert saved() == copied
    copy_intranet()
    rules.check()
    save.click()
    expect(review).to_contain_text("Extend block rule “Office only” to Other")
    review.get_by_role("button", name="Cancel").click()
    expect(rules).to_be_checked()
    assert saved() == copied
    save.click()
    confirm.click()
    expect(page.locator("dialog[open]")).to_have_count(0)
    office, shared = before["rules"]
    assert saved() == {**copied, "rules": [{**office, "sites": ["Intranet", "Other"]}, shared]}


def check_route_save(page):
    """Save a real edit while controlling only the reported publication progress."""
    mode = "retrying"
    endpoint = "**/api/live?*"

    def live(route):
        response = route.fetch()
        data = response.json()
        if mode != "ready":
            data["routes"].update(state=mode, appliedRevision="previous", pendingMilliseconds=2100)
            data["notices"].append(dict(level="warning", text="Routes unavailable.", page="settings", section="routes"))
        route.fulfill(response=response, json=data)

    page.route(endpoint, live)
    try:
        page.get_by_role("button", name="Save", exact=True).click()
        expect(page.get_by_role("dialog")).to_have_count(0)
        toast = page.locator(".toast")
        expect(toast).to_have_text("Settings saved. Retrying route update.")
        page.get_by_role("link", name="View route status").click()
        expect(page.get_by_role("heading", name="Route status")).to_be_focused()
        for mode, message in [("pending", "Applying routes…"), ("failed", "Route update failed. Check Settings."),
                              ("ready", "Routes ready.")]:
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            expect(toast).to_have_text("Settings saved. " + message)
        expect(page.get_by_role("link", name="View route status")).to_have_count(0)
    finally:
        page.unroute(endpoint, live)
    page.get_by_role("navigation").get_by_role("link", name="Sites").click()
    expect(page.get_by_role("button", name="Edit Intranet")).to_be_visible()


def check_dashboard(page):
    period = page.get_by_role("group", name="Chart period")
    expect(period.get_by_role("radio", name="10 minutes")).to_be_checked()

    # One keystroke after sign-in marks one poll. No intervening clicks or form changes.
    def live(request):
        return "/api/live?" in request.url

    with page.expect_request(lambda request: live(request) and request.headers.get("x-hyproxy-activity") == "1"):
        page.keyboard.press("Tab")
    idle = page.wait_for_event("request", predicate=live)
    assert "x-hyproxy-activity" not in idle.headers

    expect(page.get_by_role("img", name="Requests per 10 seconds")).to_have_accessible_name(
        "Requests per 10 seconds: answered 0, blocked 0, failed 0, reload 503s 0. Use the arrow keys to read single values.")
    period.get_by_role("radio", name="1 hour").check()
    expect(page.get_by_role("img", name="Requests per 60 seconds")).to_be_visible()
    page.keyboard.press("ArrowRight")
    expect(period.get_by_role("radio", name="24 hours")).to_be_checked()
    expect(page.get_by_role("img", name="Requests per 900 seconds")).to_be_visible()

    check_sample(page)
    expect(period.get_by_role("radio", name="10 minutes")).to_be_checked()
    # Use a single synthetic poll so the display check does not rely on a routing race.
    def two_503s(route):
        response = route.fetch()
        data = response.json()
        common = dict(time=data["now"], method="GET", host="intranet.example", path="/orders/" + "regional-fulfillment/" * 8, status=503,
                      client="127.0.0.1", detail="", site="Intranet", received=0, sent=0, milliseconds=1)
        data["requests"] = [dict(common, id=151, result="reloading", server=""),
                            dict(common, id=152, result="forwarded", server="http://127.0.0.1:1")]
        route.fulfill(response=response, json=data)

    page.route("**/api/live?*", two_503s, times=1)
    which = page.get_by_label("Which requests")
    which.select_option("reloading")
    expect(page.get_by_text("Reload (503)", exact=True)).to_be_visible()
    expect(page.get_by_text("This tab missed 150 requests between updates.", exact=False)).to_be_visible()
    expect(page.get_by_text("503 from server", exact=True)).to_have_count(0)
    which.select_option("failed")
    expect(page.get_by_text("Reload (503)", exact=True)).to_have_count(0)
    expect(page.get_by_text("503 from server", exact=True)).to_be_visible()
    which.select_option("all")
    page.get_by_role("button", name="Pause list").click()
    expect(page.locator("#request-coverage")).to_contain_text("List paused")
    page.get_by_role("button", name="Resume list").click()

    check_details(page)

    # Narrow screens use a disclosure to reach the same pages.
    desktop = page.viewport_size
    page.set_viewport_size({"width": 390, "height": 844})
    page.emulate_media(color_scheme="dark")
    menu = page.get_by_role("button", name="Pages")
    expect(menu).to_have_attribute("aria-expanded", "false")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    menu.press("Enter")
    sites = page.get_by_role("navigation").get_by_role("link", name="Sites")
    sites.press("Escape")
    expect(menu).to_be_focused()
    expect(menu).to_have_attribute("aria-expanded", "false")
    menu.press("Enter")
    sites.press("Enter")
    expect(page.get_by_role("heading", name="Sites", exact=True)).to_be_focused()
    expect(menu).to_have_attribute("aria-expanded", "false")
    page.keyboard.press("Tab")
    expect(page.get_by_role("button", name="Apply access settings")).to_be_focused()
    page.reload()
    expect(page.get_by_role("button", name="Edit Intranet")).to_be_visible()
    page.set_viewport_size(desktop)
    page.emulate_media(color_scheme="light")
    expect(page.get_by_role("link", name="Sites", exact=True)).to_have_attribute("aria-current", "page")


def check_freshness(page):
    endpoint = "**/api/live?*"
    pending = []
    status = page.locator('.freshness[role="status"]')
    navigation = page.get_by_role("navigation")
    traffic = page.get_by_role("heading", name="Traffic", exact=True)
    notices = page.locator(".notices")

    # Leave the first request unanswered. The dashboard must time it out and start a retry
    # without operator intervention. Hold the retry too, so navigation cannot mask a failure.
    def stall(route):
        pending.append(route)

    page.route(endpoint, stall)
    try:
        page.wait_for_event("request", predicate=lambda request: "/api/live?" in request.url)
        with page.expect_request(endpoint, timeout=14000):
            expect(status).to_contain_text("Last updated", timeout=10000)
            expect(status).to_contain_text("Trying again…")
            expect(notices).to_contain_text("Intranet still has acceptAnyCertificate")
            navigation.get_by_role("link", name="Traffic", exact=True).press("Enter")
            expect(traffic).to_be_focused()
            expect(status).to_contain_text("Last updated")
        expect(status).to_contain_text("Trying again…")
        assert len(pending) == 2
        pending[1].continue_()
        expect(status).to_have_text("Live updates resumed.")
        expect(traffic).to_be_focused()
    finally:
        page.unroute(endpoint, stall)
        navigation.get_by_role("link", name="Sites", exact=True).click()


def check_operator_monitoring(page):
    page.locator("nav").get_by_text("Accounts").click()
    expect(page.get_by_text("Audit history", exact=True)).to_be_visible()
    reminder = page.get_by_text("Only the built-in account exists.", exact=False)
    expect(reminder).to_be_visible()
    page.get_by_role("button", name="Add account").click()
    dialog = page.get_by_role("dialog", name="Add administrator")
    dialog.get_by_label("Account name", exact=True).fill("duty.test")
    password = secrets.token_urlsafe(24)
    dialog.get_by_label("Password", exact=True).fill(password)
    dialog.get_by_label("Repeat password", exact=True).fill(password)
    dialog.get_by_role("button", name="Save").click()
    expect(page.get_by_text("Created administrator duty.test", exact=True)).to_be_visible()
    expect(reminder).to_have_count(0)
    page.get_by_role("button", name="Remove duty.test").click()
    page.get_by_role("button", name="Remove account").click()
    expect(reminder).to_be_visible()

    page.locator("nav").get_by_text("Settings").click()

    routes = page.get_by_role("status", name="Route status")
    expect(routes).to_contain_text("Routes ready")
    health = page.get_by_role("region", name="WAF inspection health")
    expect(health).to_contain_text("All sites since process start")

    def failed_inspection(route):
        response = route.fetch()
        data = response.json()
        data["inspection"].update(enabled=True, preparation="failed", engine="unavailable",
                                  lastEvaluation="engine", completed=10, engineErrors=3, timeouts=1)
        data["inspection"]["queue"].update(permits=4, active=4, depth=3, queueLimit=32, peakDepth=32,
                                           waits=47, totalWaitMs=940, maxWaitMs=100, full=4, expired=2, cancelled=7)
        route.fulfill(response=response, json=data)

    page.route("**/api/live?*", failed_inspection)
    expect(health).to_contain_text("Engine unavailable · Warmup failed · Last evaluation engine error")
    expect(health).to_contain_text("Active 4 of 4 · Waiting 3 of 32 · Peak queue 32")
    expect(health).to_contain_text("Completed 10 · Engine errors 3 · Timeouts 1")
    expect(health).to_contain_text("Waits 47 · Total wait 940 ms · Longest wait 100 ms")
    expect(health).to_contain_text("Queue full 4 · Wait expired 2 · Cancelled while waiting 7")
    page.unroute("**/api/live?*", failed_inspection)
    expect(health).not_to_contain_text("Engine unavailable")

    # A successful settings read, a stale publisher and a failed route update are independent signals.
    def stale_publisher(route):
        response = route.fetch()
        data = response.json()
        assert data["routes"]["committedRevision"] == data["routes"]["appliedRevision"]
        data["routes"].update(state="failed", appliedRevision="previous", retries=3,
                              pendingMilliseconds=1700, failure="The route table could not be applied.")
        data["sync"] = dict(role="follower", problem=None, countryDatabaseVerified=True,
                            publisherProblem="Publisher heartbeat is stale.", publisherHeartbeatUtc=data["now"])
        route.fulfill(response=response, json=data)

    page.route("**/api/live?*", stale_publisher, times=1)
    status = page.get_by_role("status").filter(has_text="Publisher heartbeat is stale.")
    expect(status).to_contain_text("Country database matches the publisher.")
    expect(status).to_contain_text("Last publisher heartbeat")
    expect(routes).to_contain_text("Route update failed · Retries 3 · Pending for 1700 ms. The route table could not be applied.")
    expect(routes).to_contain_text("Last applied revision previous")
    expect(page.get_by_text("This server manages its own settings.")).to_be_visible()
    expect(routes).to_contain_text("Routes ready")


def check_journey(page, browser, url, password, public, settings):
    check_dashboard(page)
    legacy_warning = page.get_by_text("Intranet still has acceptAnyCertificate", exact=False)
    expect(legacy_warning).to_be_visible()
    check_freshness(page)
    page.get_by_role("button", name="Edit Intranet").click()
    page.get_by_text("More settings", exact=True).click()
    expect(page.get_by_role("checkbox", name="Accept any certificate", exact=False)).to_have_count(0)
    expect(page.get_by_role("dialog")).to_contain_text("valid certificate trusted by this computer")
    page.get_by_label("Requests per minute per client IP").fill("60")
    page.get_by_label("Set response headers").fill("X-Office: test")
    page.get_by_label("Set request headers").fill("X-Region: East\nx-region: West")
    test = page.get_by_role("button", name="Test", exact=True)
    test.click()
    expect(page.get_by_role("dialog")).to_contain_text("is repeated")
    page.get_by_label("Set request headers").fill("X-Region: East")
    page.get_by_label("Page to check").fill("/status")
    page.get_by_label("Only a success").check()
    with page.expect_request("**/api/test-server") as probe:
        test.click()
    assert probe.value.post_data_json == {
        "address": "http://127.0.0.1:1", "hosts": ["intranet.example"], "sendOriginalHost": True,
        "path": "/status", "requireSuccess": True, "requestHeaders": {"X-Region": "East"},
    }
    with page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/api/config")) as commit:
        check_route_save(page)
    previous_version = commit.value.request.post_data_json["basedOn"]
    saved_version = commit.value.json()["version"]
    assert previous_version != saved_version
    check_events(page)
    check_draft(page)
    check_validation(page)
    check_sections(page)
    page.reload()
    expect(page.get_by_text("60 requests per minute", exact=False)).to_be_visible()
    expect(legacy_warning).to_have_count(0)
    saved = json.loads(settings.read_text(encoding="utf-8"))
    assert saved["sites"][0]["acceptAnyCertificate"] is False
    assert saved["rules"][0]["sites"] == ["Intranet"]
    assert saved["sites"][0]["responseHeaders"] == {"X-Office": "test"}
    try:
        urlopen(Request(f"http://127.0.0.1:{public}/", headers={"Host": "intranet.example"}), timeout=5)
    except HTTPError as failure:
        assert failure.code == 403
    else:
        raise AssertionError("Request should have been blocked")

    page.get_by_role("link", name="Traffic", exact=True).click()
    page.get_by_label("Which requests").select_option("blocked")
    request = page.get_by_role("row").filter(has_text="GET intranet.example/")
    expect(request).to_contain_text("Blocked")
    expect(request).to_contain_text('By the rule "Office only"')
    page.get_by_label("Find requests").fill("absent.example")
    expect(page.get_by_text("No matching requests")).to_be_visible()
    page.get_by_label("Find requests").clear()
    expect(request).to_be_visible()

    check_operator_monitoring(page)
    database = page.locator("section").filter(has=page.get_by_role("heading", name="Country database"))
    expect(database).to_contain_text("Bundled")
    expect(database).to_contain_text("SHA-256")
    logging = page.get_by_label("Write every request to a file")
    queries = page.get_by_label("Include query parameter names in CSV files")
    logging.uncheck()
    expect(queries).to_be_disabled()
    logging.check()
    expect(queries).to_be_enabled()
    with page.expect_download() as download:
        page.get_by_role("button", name="Export JSON").click()
    data = json.loads(download.value.path().read_text(encoding="utf-8"))
    assert data == saved
    page.get_by_role("button", name="Show backups").click()
    page.get_by_role("button", name="Restore", exact=True).first.click()
    comparison = page.get_by_role("dialog", name="Replace active settings?")
    expect(comparison).to_contain_text("Intranet · Requests per minute")
    expect(comparison).to_contain_text("Current · 60")
    expect(comparison).to_contain_text("Proposed · 0")
    expect(comparison).to_contain_text("X-Region")
    expect(comparison).not_to_contain_text("East")
    comparison.get_by_role("button", name="Cancel").click()
    assert json.loads(settings.read_text(encoding="utf-8")) == saved
    page.get_by_role("button", name="Restore", exact=True).first.click()
    with page.expect_event("load"):
        page.get_by_role("button", name="Replace settings").click()
    expect(page.get_by_role("button", name="Import JSON")).to_be_visible()
    assert json.loads(settings.read_text(encoding="utf-8"))["sites"][0]["requestsPerMinute"] == 0
    page.get_by_label("Configuration file").set_input_files(download.value.path())
    page.get_by_role("button", name="Import JSON").click()
    with page.expect_event("load"):
        page.get_by_role("button", name="Replace settings").click()
    assert json.loads(settings.read_text(encoding="utf-8")) == saved
    check_import_selection(page, settings)
    check_busy_port(page, public)
    check_server_tests(page)
    check_shared_rule(page, settings)
    check_rule_paths(page, settings)
    check_rule_toggle(page, settings)
    check_country_blocks(page, settings)
    check_site_countries(page, settings)
    check_waf(page, settings)
    check_security_report(page)
    check_country_groups(page, settings)
    check_editing(page, browser, url, password, settings)
    # Keep server revocation pending while checking that the tab signs out immediately.
    pending = []
    page.route("**/api/sign-out", lambda route: pending.append(route), times=1)
    with page.expect_request("**/api/sign-out"):
        page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_label("Password", exact=True)).to_be_visible(timeout=4000)
    expect(page.get_by_role("navigation")).to_have_count(0)
    assert page.evaluate("""['reverse-proxy-key', 'reverse-proxy-account']
        .every(key => sessionStorage.getItem(key) === null)""")
    with page.expect_response("**/api/sign-out"):
        pending[0].continue_()
    page.get_by_label("Password", exact=True).fill(password)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("button", name="Edit Intranet")).to_be_visible()


def exercise(folder, scenario, chromium, package):
    exe = Path(__file__).resolve().parents[2] / "src/ReverseProxy/bin/Release/net10.0/ReverseProxy.dll"
    command = [str(package)] if package else ["dotnet", str(exe)]
    data = ["--data", str(folder)]
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("HYPROXY_SYNC_")}
    password = secrets.token_urlsafe(24)
    subprocess.run([*command, "set-password", *data], input=(password + "\n").encode(), env=environment, check=True)
    public, admin = ports()
    config = {
        "listen": {"address": "127.0.0.1", "httpPort": public, "httpsPort": None, "adminPort": admin},
        "sites": [{"name": name, "hosts": [name.lower() + ".example"], "servers": [{"address": "http://127.0.0.1:1"}],
                   "healthCheck": {"enabled": False}} for name in ("Intranet", "Other")],
        "rules": [{"name": "Office only", "action": "block", "sites": ["intranet"]},
                  {"name": "Shared", "action": "block", "sites": ["Intranet", "Other"],
                   "paths": ["/private", "/catalog,/weekly", "/items;/details"],
                   "servers": ["http://127.0.0.1:1"]}],
    }
    config["sites"][0]["acceptAnyCertificate"] = True
    if scenario == "rules":
        config["sites"] = [{"name": name, "hosts": [f"site{i}.example"], "healthCheck": {"enabled": False},
                            "servers": [{"address": "http://127.0.0.1:1"}]} for i, name in enumerate(("K", "K", "Z"))]
        config["rules"] = [{"name": "Office only", "action": "block", "sites": ["K"]}]
        config["rules"].extend({"name": "Repeated", "action": "block", "paths": [path]}
                               for path in ("/one", "/two", "/two"))
    settings = folder / "config.json"
    settings.write_text(json.dumps(config), encoding="utf-8")
    process = subprocess.Popen([*command, *data], env=environment)
    url = f"http://127.0.0.1:{admin}/"
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("The service exited during startup")
            try:
                with urlopen(url + "api/hello", timeout=0.3) as result:
                    if json.load(result)["passwordSet"]:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError("Admin listener did not start")

        if scenario in ("journey", "assets"):
            check_assets(url)
        if scenario == "assets":
            return

        with sync_playwright() as playwright:
            browser = (playwright.chromium.launch(executable_path=chromium) if chromium
                       else playwright.chromium.launch(channel="msedge"))
            page = browser.new_page()
            page.set_default_timeout(10000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url)
            page.get_by_label("Password", exact=True).fill(password)
            page.get_by_role("button", name="Sign in").click()
            if scenario == "audit":
                check_settings_audit(page, settings)
            elif scenario == "rules":
                check_saves(page, password)
                check_rule_targets(page, settings)
            else:
                check_journey(page, browser, url, password, public, settings)
                check_admin_port(page, url, admin, password)
            assert not errors, errors
            browser.close()
    finally:
        process.terminate()
        process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", metavar="PATH", help="Use a local Chromium executable instead of Edge.")
    parser.add_argument("--scenario", choices=("all", "journey", "audit", "rules", "assets"), default="all")
    parser.add_argument("--package", type=Path, help="Check the dashboard served by a verified test executable.")
    args = parser.parse_args()
    if args.package and args.scenario != "assets":
        parser.error("--package requires --scenario assets")
    # Audit counts belong to a single operator session in a fresh data directory.
    scenarios = ("journey", "audit", "rules") if args.scenario == "all" else (args.scenario,)
    for scenario in scenarios:
        with tempfile.TemporaryDirectory(prefix="hyproxy-ui-") as directory:
            exercise(Path(directory), scenario, args.chromium, args.package)
        print(f"Admin {scenario} scenario passed.")
    if args.scenario == "all":
        print("Admin browser smoke test passed.")
