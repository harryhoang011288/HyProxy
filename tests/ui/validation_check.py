"""Verify field hints and errors through the browser accessibility tree."""
import re

from playwright.sync_api import expect


def check_validation(page):
    page.get_by_role("button", name="Add site", exact=True).click()
    editor = page.get_by_role("dialog", name="Add site", exact=True)
    save = editor.get_by_role("button", name="Save", exact=True)
    name = editor.get_by_label("Name", exact=True)
    hosts = editor.get_by_label("Host names", exact=True)
    servers = editor.get_by_label("Address of the server", exact=True)
    hint = "For this page, the rules and the log."
    address_error = re.compile("Enter the server's address")
    expect(name).to_have_accessible_description(hint)
    redirect = editor.get_by_role("checkbox", name="Send visitors from http:// to https://", exact=True)
    expect(redirect).to_have_accessible_description(re.compile("Needs a certificate"))

    save.click()
    expect(name).to_be_focused()
    expect(name).to_have_accessible_description(hint + " Give the site a name of up to 60 characters.")
    expect(hosts).to_have_accessible_description(re.compile("Enter at least one host name"))
    expect(servers).to_have_accessible_description(address_error)
    first_error = servers.get_attribute("aria-describedby")
    name.fill("Test site")
    expect(name).to_have_accessible_description(hint)
    expect(name).not_to_have_attribute("aria-invalid", "true")
    hosts.fill("test.example")

    # A second invalid server must get its own error and retain it after reindexing.
    editor.get_by_role("button", name="Add server").click()
    save.click()
    expect(servers.first).to_be_focused()
    expect(servers.last).to_have_accessible_description(address_error)
    expect(servers.first).to_have_attribute("aria-describedby", first_error)
    second_error = servers.last.get_attribute("aria-describedby")
    assert second_error and second_error != first_error
    editor.get_by_role("button", name="Remove this server").first.click()
    expect(servers).to_have_attribute("aria-describedby", second_error)
    expect(servers).to_have_accessible_description(address_error)
    servers.fill("http://127.0.0.1:1")
    expect(servers).to_have_accessible_description("")
    expect(editor.locator("[aria-invalid]")).to_have_count(0)
    page.once("dialog", lambda dialog: dialog.accept())
    page.keyboard.press("Escape")
    expect(editor).to_have_count(0)
