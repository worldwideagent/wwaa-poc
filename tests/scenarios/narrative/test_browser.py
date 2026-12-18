"""Strict page-driver behaviour against small in-process HTML pages."""

from __future__ import annotations

import httpx
import pytest

from scenarios.narrative.approval import OwnerConsoleApproval
from scenarios.narrative.browser import Browser, ForeignOriginError, UnreachableURLError
from tests.scenarios.narrative.fakes import FakeApprovalSite, FakeSite, SyncASGITransport

pytestmark = pytest.mark.unit


def browser_for(site: FakeSite, entry: str = "http://pages.test/") -> Browser:
    """Construct a persona whose HTTP transport never leaves the process."""
    return Browser("test-persona", (entry,), transport=SyncASGITransport(site))


def test_form_redirect_hidden_fields_cookies_and_browser_headers() -> None:
    """A normal form POST carries Origin, Referer, content type, CSRF, and its session cookie."""
    site = FakeSite()
    with browser_for(site) as browser:
        page = browser.open_entry("http://pages.test")
        page.fill("Coarse region", "lakes", form="Save changes")
        result = page.submit("Save changes")
        result.expect("Saved lakes")

    post = next(request for request in site.requests if request["method"] == "POST")
    assert post["origin"] == "http://pages.test"
    assert post["referer"] == "http://pages.test/"
    assert post["content_type"] == "application/x-www-form-urlencoded"
    assert "fake_session=persona-cookie" in post["cookie"]
    assert "_csrf=anti-forgery-value" in post["body"]
    assert "checked=yes" in post["body"]
    assert "unchecked" not in post["body"]


def test_origin_enforcing_page_accepts_driver_and_refuses_non_browser_posts() -> None:
    """The fake server's missing/foreign Origin failures distinguish the driver's valid request."""
    site = FakeSite()
    transport = SyncASGITransport(site)
    with httpx.Client(transport=transport, base_url="http://pages.test") as raw:
        assert raw.post("/submit", data={"_csrf": "anti-forgery-value"}).status_code == 403
        assert raw.post(
            "/submit",
            data={"_csrf": "anti-forgery-value"},
            headers={"Origin": "http://foreign.test"},
        ).status_code == 403
    with browser_for(site) as browser:
        browser.open_entry("http://pages.test")
        browser.submit("Save changes", fields={"Coarse region": "lakes"}).expect("Saved lakes")


def test_links_use_accessible_names_and_get_forms_submit_existing_fields() -> None:
    """Accessible link text and a labelled GET control drive real query submission."""
    site = FakeSite()
    with browser_for(site) as browser:
        page = browser.open_entry("http://pages.test")
        page.click("Continue to result").expect("Redirect finished")
        page = browser.open_entry("http://pages.test")
        page.submit("Look up", fields={"Visible query": "coarse"}).expect("Found coarse")


def test_unknown_fields_unreachable_urls_and_foreign_hosts_are_refused() -> None:
    """The script cannot invent a control, an endpoint, or a destination host."""
    site = FakeSite()
    with browser_for(site) as browser:
        page = browser.open_entry("http://pages.test")
        with pytest.raises(LookupError, match="editable field"):
            page.fill("Not a field", "value", form="Save changes")
        with pytest.raises(UnreachableURLError, match="not obtained"):
            browser.get("http://pages.test/result")
        with pytest.raises(ForeignOriginError, match="outside configured"):
            page.click("Foreign destination")


def test_cross_origin_redirect_is_refused() -> None:
    """A reachable entry may not bounce the persona to another host."""
    site = FakeSite()
    with browser_for(site, "http://pages.test/cross-redirect") as browser:
        with pytest.raises(ForeignOriginError, match="another origin"):
            browser.open_entry("http://pages.test")


def test_poll_reloads_with_bounded_attempts() -> None:
    """Polling observes a later page state without sleep or wall-clock assertions."""
    site = FakeSite()
    with browser_for(site, "http://pages.test/slow") as browser:
        browser.open_entry("http://pages.test")
        browser.poll("Ready eventually", attempts=3, interval=0, timeout=0).expect("Ready eventually")
    assert site.slow_reads == 3


def test_owner_approval_types_back_visible_code() -> None:
    """The replaceable console driver reads a code card and submits its approval form."""
    site = FakeApprovalSite()
    with Browser("sam", ("http://owner.test/",), transport=SyncASGITransport(site)) as browser:
        browser.open_entry("http://owner.test")
        card = browser.click("Review Verified Card")
        assert "739104" in card.text
        assert "739104" not in card.excerpt()
        page = OwnerConsoleApproval().approve(browser, "http://owner.test")
        page.expect("Issue Root Mandate")
        page.expect("APPROVED")
    assert len(site.submissions) == 1
    assert site.submissions[0]["origin"] == "http://owner.test"
    assert site.submissions[0]["path"] == "/approvals/sam"
    assert "approval_code=739104" in site.submissions[0]["body"]


def test_owner_approval_within_selects_one_of_two_cards() -> None:
    """Alex's card and Sam's card share a label. The account text picks one."""
    site = FakeApprovalSite(accounts=("sam", "alex"))
    with Browser("alex", ("http://owner.test/",), transport=SyncASGITransport(site)) as browser:
        page = OwnerConsoleApproval().approve(browser, "http://owner.test", within="alex")
        page.expect("Issue Root Mandate")
        page.expect("APPROVED")
    assert site.submissions[-1]["path"] == "/approvals/alex"
