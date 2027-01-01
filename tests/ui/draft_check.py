"""Closing a site editor must protect both field edits and server-list edits."""
from playwright.sync_api import expect


def check_draft(page):
    edit = page.get_by_role("button", name="Edit Intranet", exact=True)
    editor = page.get_by_role("dialog", name="Edit Intranet", exact=True)
    add = editor.get_by_role("button", name="Add server", exact=True)
    remove = editor.get_by_role("button", name="Remove this server", exact=True)
    cancel = editor.get_by_role("button", name="Cancel", exact=True)
    name = editor.get_by_label("Name", exact=True)
    prompts = []
    discard = False

    def confirm(dialog):
        prompts.append(dialog.message)
        if discard:
            dialog.accept()
        else:
            dialog.dismiss()

    page.on("dialog", confirm)
    try:
        edit.click()
        expect(remove).to_have_count(1)
        page.keyboard.press("Escape")
        expect(editor).to_have_count(0)

        edit.click()
        editor.locator("summary", has_text="Trusted countries").click()
        expect(editor.get_by_role("checkbox", name="Only allow trusted countries", exact=True)).to_be_visible()
        editor.locator("summary", has_text="Test access").click()
        editor.get_by_label("Client's IP address").fill("127.0.0.1")
        cancel.click()
        expect(editor).to_have_count(0)
        assert not prompts

        edit.click()
        add.click()
        page.keyboard.press("Escape")
        expect(remove).to_have_count(2)
        remove.last.click()
        cancel.click()
        expect(editor).to_have_count(0)
        assert prompts == ["Close without saving your changes?"]

        edit.click()
        remove.click()
        cancel.click()
        expect(editor).to_be_visible()
        expect(remove).to_have_count(0)
        discard = True
        page.keyboard.press("Escape")
        expect(editor).to_have_count(0)
        assert len(prompts) == 3

        edit.click()
        expect(remove).to_have_count(1)
        discard = False
        name.fill("Intranet copy")
        cancel.click()
        expect(name).to_have_value("Intranet copy")
        name.fill("Intranet")
        page.keyboard.press("Escape")
        expect(editor).to_have_count(0)
        assert len(prompts) == 4

        edit.click()
        editor.locator("summary", has_text="More settings").click()
        editor.get_by_label("Set request headers").fill("incomplete")
        discard = True
        cancel.click()
        expect(editor).to_have_count(0)
        assert len(prompts) == 5
    finally:
        page.remove_listener("dialog", confirm)
