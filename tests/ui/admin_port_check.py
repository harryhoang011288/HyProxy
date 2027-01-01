"""Simulate an admin listener that stays on its original port until a later retry."""
from playwright.sync_api import expect


def check_admin_port(page, url, admin, password):
    other = 9200 if admin != 9200 else 9201
    destination = f"http://127.0.0.1:{other}/"
    mode = "busy"
    unexpected = []

    def intercept(route):
        target = route.request.url
        if not target.startswith(url):
            unexpected.append(target)
            route.abort()
        elif target == url + "api/config":
            snapshot = route.fetch().json()
            snapshot["config"]["listen"]["adminPort"] = other
            route.fulfill(json=snapshot)
        elif target.startswith(url + "api/live?"):
            if mode == "offline":
                route.abort()
            elif mode == "redirect":
                route.fulfill(status=307, headers={"Location": destination})
            elif mode == "expired":
                route.fulfill(status=401, json={})
            else:
                live = route.fetch().json()
                listener = next(port for port in live["ports"] if port["name"] == "Admin page")
                listener.update(wanted=other, problem="Port is busy.")
                if mode == "unknown":
                    listener.update(open=None)
                if mode == "moved":
                    listener.update(open=other, problem=None)
                route.fulfill(json=live)
        else:
            route.continue_()

    def poll():
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")

    page.route("**/*", intercept)
    try:
        page.goto(url + "#settings")
        page.reload()
        busy = page.get_by_text(f"Configured {other} · Active {admin}", exact=False)
        expect(busy).to_be_visible()
        status = page.locator('.freshness[role="status"]')
        key = "sessionStorage.getItem('reverse-proxy-key') !== null"
        link = page.locator(f'a[href="{destination}"]')

        # One dropped poll cannot discard a session. Wait for an automatic retry.
        mode = "offline"
        poll()
        expect(status).to_contain_text(f"Last confirmed admin port {admin}")
        expect(link).to_have_count(0)
        assert page.evaluate(key)
        mode = "busy"
        expect(status).to_have_text("Live updates resumed.")
        expect(busy).to_be_visible()

        # No listener, then an unreachable original endpoint. A redirect cannot
        # confirm a new listener or transfer a bearer key.
        mode = "unknown"
        poll()
        expect(status).to_contain_text("The active admin port is unknown.")
        mode = "offline"
        with page.expect_event("requestfailed", predicate=lambda request: "/api/live?" in request.url):
            poll()
        mode = "redirect"
        with page.expect_event("requestfailed", predicate=lambda request: "/api/live?" in request.url):
            poll()
        expect(status).to_contain_text("event 110 on the server")
        expect(link).to_have_count(0)
        assert page.evaluate(key)
        mode = "expired"
        poll()
        expect(page.get_by_text("You have been signed out.", exact=False)).to_be_visible()
        assert not page.evaluate(key)

        # After a fresh sign-in, only the matching open listener warrants a link.
        mode = "busy"
        page.get_by_label("Password", exact=True).fill(password)
        page.get_by_role("button", name="Sign in").click()
        expect(busy).to_be_visible()
        mode = "moved"
        poll()
        expect(page.get_by_role("heading", name="This page has moved")).to_be_visible()
        expect(link).to_have_text(destination)
        assert not page.evaluate(key)
        assert not unexpected
    finally:
        page.unroute("**/*", intercept)
