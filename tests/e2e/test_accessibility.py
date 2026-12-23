"""Automatic accessibility check (axe-core) of every page, at desktop and phone size: no problem of
moderate impact or above (only "minor" ones would pass)."""

import pytest
from axe_playwright_python.sync_playwright import Axe
from playwright.sync_api import expect

from .test_panel_browser import PAGES

AXE = Axe()


@pytest.mark.parametrize("path", PAGES + ["/login"])
def test_no_serious_accessibility_problems(signed_in, path):
    page = signed_in
    page.goto(page.base + path)
    # preload off: axe would fetch the Google Fonts CSS, which the panel's CSP (rightly) blocks.
    results = AXE.run(page, options={"resultTypes": ["violations"], "preload": False})
    problems = [f"{v['id']} ({v['impact']}): {v['help']} — {len(v['nodes'])}× e.g. {v['nodes'][0]['target']}"
                for v in results.response["violations"] if v["impact"] in ("moderate", "serious", "critical")]
    assert not problems, "\n".join(problems)


FOCUSED = "() => document.activeElement.textContent.replace(/\\s+/g, ' ').trim()"


def test_the_automatic_refresh_keeps_the_focus_and_the_open_sections(signed_in):
    page = signed_in
    page.goto(page.base + "/dominios/example.com")
    fold = page.locator("#config-fold")
    was_open = fold.evaluate("d => d.open")
    page.locator("#config-fold > summary").focus()
    page.keyboard.press("Enter")
    before = page.evaluate(FOCUSED)
    page.evaluate("document.body.dataset.old = '1'")
    page.evaluate("document.getElementById('update-now').click()")  # what the refresh runs
    page.wait_for_function("!document.body.dataset.old && document.readyState === 'complete'")
    assert page.evaluate(FOCUSED) == before and fold.evaluate("d => d.open") is not was_open


def test_the_message_after_saving_takes_the_focus_once(signed_in):
    page = signed_in
    page.goto(page.base + "/ajustes/cambio")
    page.locator("#cloudflare-save").click()
    message = page.locator("[data-flash]")
    expect(message).to_be_focused()
    expect(message).to_be_in_viewport()
    assert page.url.endswith("/ajustes/cambio#cloudflare")  # a reload does not show it again
    page.goto(page.base + "/dominios/example.com?error=Fallo#eliminar")  # an anchor far below the message
    expect(page.locator("[data-flash]")).to_be_focused()
    expect(page.locator("[data-flash]")).to_be_in_viewport()


def test_only_frames_that_scroll_are_a_keyboard_stop(signed_in):
    page = signed_in
    page.goto(page.base + "/dominios")
    frame = page.locator(".table-wrap").first
    for width in (1280, 390):
        page.set_viewport_size({"width": width, "height": 800})
        page.wait_for_timeout(100)
        assert frame.evaluate("f => f.hasAttribute('tabindex') === f.scrollWidth > f.clientWidth + 1")


@pytest.mark.parametrize("path", PAGES)
def test_pages_fit_with_400_percent_zoom_and_with_large_text(signed_in, path):
    page = signed_in
    browser_settings = page.context.new_cdp_session(page)
    for width, size in ((320, 16), (390, 32)):
        page.set_viewport_size({"width": width, "height": 800})
        browser_settings.send("Page.setFontSizes", {"fontSizes": {"standard": size}})
        page.goto(page.base + path)
        assert page.evaluate("parseFloat(getComputedStyle(document.documentElement).fontSize)") == size
        assert page.evaluate("document.documentElement.scrollWidth - window.innerWidth") <= 1, f"{width}px, text at {size}px"


def test_help_buttons_have_different_names(signed_in):
    page = signed_in
    page.goto(page.base + "/ajustes/cambio")
    names = page.locator("details.more > summary").evaluate_all(
        "l => l.map(s => s.getAttribute('aria-labelledby').split(' ').map(i => document.getElementById(i).textContent.trim()).join(' '))")
    assert len(names) == len(set(names)) >= 5
