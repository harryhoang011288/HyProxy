"""Check Events independently of the live dashboard poll."""
from playwright.sync_api import expect


def check_events(page):
    endpoint = "**/api/events"
    pending = []
    response = pending.append

    def intercept(route):
        response(route)

    def refresh():
        # Trigger the normal foreground refresh without waiting two seconds per case.
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")

    def event(message):
        return dict(time="2026-01-15T10:15:00Z", level="info", id=405, message=message)

    page.route(endpoint, intercept)
    navigation = page.get_by_role("navigation")
    previous = navigation.locator('[aria-current="page"]').inner_text()
    panel = page.locator("main section")
    status = panel.get_by_role("status")
    alert = panel.get_by_role("alert")
    retry = panel.get_by_role("button", name="Retry", include_hidden=True)

    try:
        with page.expect_request(endpoint):
            navigation.get_by_role("link", name="Events", exact=True).click()
        expect(status).to_have_text("Loading events…")
        # Live polls continue while the first Events request is still pending.
        for _ in range(3):
            with page.expect_response("**/api/live?*") as live:
                refresh()
            assert live.value.ok
            live.value.finished()
        assert len(pending) == 1, "Automatic Events requests overlapped"
        pending[0].abort()
        expect(alert).to_have_text("Events could not be loaded.")
        expect(panel.get_by_role("table")).to_have_count(0)

        with page.expect_request(endpoint):
            retry.click()
        expect(retry).to_be_disabled()
        pending[-1].fulfill(json=[])
        expect(status).to_have_text("No events yet.")
        expect(alert).to_have_count(0)
        expect(retry).to_be_hidden()

        response = lambda route: route.fulfill(json=[event("First event")])
        refresh()
        rows = panel.locator("tbody tr")
        expect(rows).to_contain_text(["First event"])
        response = lambda route: route.fulfill(status=503, json={"message": "Unavailable"})
        refresh()
        expect(alert).to_contain_text("Last updated")
        expect(rows).to_contain_text(["First event"])

        # A newer automatic poll succeeds while a manual retry is still in flight.
        response = pending.append
        with page.expect_request(endpoint):
            retry.click()
        expect(retry).to_be_disabled()
        older = pending[-1]
        response = lambda route: route.fulfill(json=[event("New event")])
        refresh()
        expect(rows).to_contain_text(["New event"])
        expect(alert).to_have_count(0)
        older.fulfill(json=[event("Old event")])
        expect(retry).to_be_enabled()
        expect(rows).to_contain_text(["New event"])
        expect(retry).to_be_hidden()

        # Leaving the page cancels the request before the normal read deadline.
        response = pending.append
        with page.expect_request(endpoint):
            refresh()
        with page.expect_event("requestfailed", lambda request: request.url.endswith("/api/events"), timeout=3000):
            navigation.get_by_role("link", name=previous, exact=True).click()
    finally:
        page.unroute(endpoint, intercept)
