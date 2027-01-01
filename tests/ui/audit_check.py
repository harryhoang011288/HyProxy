"""Verify a single edit and export against a fresh local audit history."""
import json

from playwright.sync_api import expect


def check_settings_audit(page, settings):
    navigation = page.get_by_role("navigation")
    navigation.get_by_role("link", name="Sites", exact=True).click()
    page.get_by_role("button", name="Edit Intranet").click()
    editor = page.get_by_role("dialog", name="Edit Intranet")
    editor.get_by_text("More settings", exact=True).click()
    editor.get_by_label("Set request headers").fill("X-Region: East")
    with page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/api/config")) as commit:
        editor.get_by_role("button", name="Save", exact=True).click()
    expect(editor).to_have_count(0)
    assert commit.value.ok
    before = commit.value.request.post_data_json["basedOn"]
    current = commit.value.json()["version"]
    assert current != before
    saved = json.loads(settings.read_text(encoding="utf-8"))
    assert saved["sites"][0]["requestHeaders"] == {"X-Region": "East"}

    navigation.get_by_role("link", name="Settings", exact=True).click()
    with page.expect_download() as download:
        page.get_by_role("button", name="Export JSON").click()
    assert json.loads(download.value.path().read_text(encoding="utf-8")) == saved

    # The export contains the configured value. Neither audit entry should disclose it.
    with page.expect_response("**/api/accounts") as accounts:
        navigation.get_by_role("link", name="Accounts", exact=True).click()
    assert "East" not in json.dumps(accounts.value.json()["audit"])
    rows = page.locator(".audit-log tbody tr")
    change = rows.filter(has_text="Saved settings")
    expect(change).to_have_count(1)
    expect(change).to_contain_text(f"Version {before} → {current}")
    expect(change).to_contain_text("Sites (1)")
    expect(change).not_to_contain_text("East")
    export = rows.filter(has_text="Prepared settings export")
    expect(export).to_have_count(1)
    expect(export.get_by_text(f"Version {current}", exact=True)).to_be_visible()
    expect(export).not_to_contain_text("East")
