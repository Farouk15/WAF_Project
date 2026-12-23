"""
Cross-site scripting detection - payloads go through the real proxy.
"""
from __future__ import annotations

from urllib.parse import quote

import pytest

XSS_PAYLOADS = [
    # script tags
    "<script>alert(1)</script>",
    "<SCRIPT SRC=//evil.example/x.js></SCRIPT>",
    "<script >alert(document.cookie)</script >",
    "</title><script>alert(1)</script>",
    # event handlers
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "<body onload=alert('xss')>",
    "<div onmouseover=\"alert(1)\">hover</div>",
    "<input autofocus onfocus=alert(1)>",
    "\" onmouseover=\"alert(1)",
    "' autofocus onfocus='alert(1)",
    # javascript: URLs
    "javascript:alert(1)",
    "<a href=\"javascript:alert(1)\">click</a>",
    "<a href=\"java\tscript:alert(1)\">x</a>",
    "<iframe src=\"javascript:alert(1)\"></iframe>",
    # other reflected patterns
    "\"><script>alert(1)</script>",
    "<iframe src=//evil.example></iframe>",
    "<object data=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\"></object>",
    "<img src=x onerror=eval(atob('YWxlcnQoMSk='))>",
    "<details open ontoggle=alert(1)>",
    # encoded / obfuscated
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "&#x3C;img src=x onerror=alert(1)&#x3E;",
    "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e",      # full-width < >
    "<scr\x00ipt>alert(1)</script>",
]


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_xss_in_query_blocked(proxy, http, payload):
    r = http.get(proxy.url + "/echo", params={"msg": payload})
    assert r.status_code == 403, f"not blocked: {payload!r}"
    assert "Cross-Site Scripting" in r.headers["X-WAF-Block-Reason"]


@pytest.mark.parametrize("payload", XSS_PAYLOADS[:12])
def test_xss_in_form_body_blocked(proxy, http, payload):
    r = http.post(proxy.url + "/feedback", data={"name": "Eve", "message": payload})
    assert r.status_code == 403


def test_xss_url_encoded_blocked(proxy, http):
    encoded = quote("<img src=x onerror=alert(1)>", safe="")
    r = http.get(f"{proxy.url}/echo?msg={encoded}")
    assert r.status_code == 403


def test_xss_double_encoded_blocked(proxy, http):
    double = quote(quote("<script>alert(1)</script>", safe=""), safe="")
    r = http.get(f"{proxy.url}/echo?msg={double}")
    assert r.status_code == 403


def test_xss_in_path_blocked(proxy, http):
    r = http.get(proxy.url + "/echo/" + quote("<script>alert(1)</script>", safe=""))
    assert r.status_code == 403


def test_xss_in_referer_header_blocked(proxy, http):
    r = http.get(proxy.url + "/", headers={"Referer": "http://x/?q=<script>alert(1)</script>"})
    assert r.status_code == 403


def test_xss_in_user_agent_blocked(proxy, http):
    r = http.get(proxy.url + "/", headers={"User-Agent": "<svg onload=alert(1)>"})
    assert r.status_code == 403


def test_safe_html_like_text_allowed(proxy, http):
    for text in ["a < b > c", "<b>bold</b> text", "x<y and y>z", "Use the onload event in JS"]:
        r = http.get(proxy.url + "/echo", params={"msg": text})
        assert r.status_code == 200, text
