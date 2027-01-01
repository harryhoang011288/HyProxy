"""Exercise bounded traffic history independently of the live chart."""
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect


def check_sample(page):
    # One failure and 210 successes before sign-in. Only the last 200 arrive.
    latest = 211
    endpoint = "**/api/live*"

    def sample(route):
        response = route.fetch()
        data = response.json()
        cursor = int(parse_qs(urlsplit(route.request.url).query).get("after", ["0"])[0])
        if latest == 1:
            data["started"] = "2026-01-01T10:00:00Z"
        data["metrics"]["day"]["requests"] = latest
        data["metrics"]["day"]["counts"][-1].update(ok=latest - 1, failed=1)
        data["requests"] = [
            dict(id=index, time=data["now"], method="GET", host="intranet.example", path="/orders",
                 result="forwarded", status=503 if index == 1 else 200, client="127.0.0.1", detail="", site="Intranet",
                 server="http://127.0.0.1:1", received=0, sent=0, milliseconds=1)
            for index in range(max(cursor, latest - 200) + 1, latest + 1)
        ]
        route.fulfill(response=response, json=data)

    page.route(endpoint, sample)
    try:
        page.reload()
        page.get_by_role("radio", name="24 hours").check()
        expect(page.locator(".legend .failed dd")).to_have_text("1")
        coverage = page.locator("#request-coverage")
        expect(coverage).to_contain_text("Showing 200 · Filters search 200 recent requests")
        expect(page.locator(".latest")).not_to_contain_text("This tab missed")
        page.get_by_label("Find requests").fill("absent")
        page.get_by_role("button", name="Recent failures").press("Enter")
        expect(page.get_by_role("heading", name="Latest requests")).to_be_focused()
        expect(page.get_by_label("Find requests")).to_have_value("")
        expect(page.locator(".latest")).to_contain_text("No failures in the 200 recent requests")
        expect(coverage).to_contain_text("Showing 0")
        page.get_by_role("button", name="Pause list").click()
        latest = 650
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator(".latest")).to_contain_text("This tab missed 239 requests")
        expect(coverage).to_contain_text("List paused · Showing 0 · Filters search 200")
        expect(page.locator(".metrics")).to_contain_text("650 HTTP requests")
        page.get_by_role("button", name="Resume list").click()
        expect(coverage).to_contain_text("Filters search 400")
        latest = 850
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(coverage).to_contain_text("Filters search 500")
        page.get_by_role("button", name="Clear filters").click()
        expect(coverage).to_contain_text("Showing 200 · Filters search 500")
        expect(page.locator(".requests tbody tr")).to_have_count(200)
        page.get_by_role("button", name="Pause list").click()
        latest = 1
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(coverage).to_contain_text("Showing 1 · Filters search 1 recent request")
        expect(coverage).not_to_contain_text("List paused")
        expect(page.locator(".latest")).not_to_contain_text("This tab missed")
    finally:
        page.unroute(endpoint, sample)
        page.reload()
