"""Inspect long request addresses and event IDs without panning or hovering."""
from playwright.sync_api import expect


def check_details(page):
    desktop = page.viewport_size
    navigation = page.get_by_role("navigation")

    def fits(panel):
        assert panel.evaluate("el => el.scrollWidth <= el.clientWidth"), page.viewport_size

    row = page.locator('.requests tr[data-id="152"]')
    summary = row.locator("summary")
    info = row.locator("details .detail")
    expect(summary).to_contain_text("GET intranet.example/")
    expect(info).to_be_hidden()
    summary.press("Enter")
    expect(info).to_contain_text("Request #152")
    expect(info).to_contain_text("0 bytes received from the client, 0 bytes sent")
    expect(info).to_be_visible()
    sizes = [1024, 820, 390, 320]
    for width in [1366, *sizes]:
        page.set_viewport_size({"width": width, "height": 844})
        fits(page.locator(".latest > .table"))
        fits(summary)
        expect(row.locator(".server")).to_contain_text("http://127.0.0.1:1")
        expect(row.locator(".result")).to_contain_text("503 from server")
        expect(row.locator(".took")).to_be_visible()
    summary.press("Space")
    expect(info).to_be_hidden()

    page.set_viewport_size(desktop)
    navigation.get_by_role("link", name="Events", exact=True).click()
    events = page.locator(".event-log")
    expect(events.get_by_text("400", exact=True).first).to_be_visible()
    for width in sizes:
        page.set_viewport_size({"width": width, "height": 844})
        fits(events)
        fits(events.locator("td.wrap").first)
    page.set_viewport_size(desktop)
    navigation.get_by_role("link", name="Traffic", exact=True).click()
    expect(page.get_by_role("heading", name="Traffic", exact=True)).to_be_visible()
