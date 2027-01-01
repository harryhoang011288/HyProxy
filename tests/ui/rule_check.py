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
