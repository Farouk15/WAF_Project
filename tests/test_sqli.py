"""
SQL injection detection - every payload is sent THROUGH THE PROXY and must
come back as 403 with the SQL Injection category.  All traffic stays on
127.0.0.1 (the local test backend).
"""
from __future__ import annotations

from urllib.parse import quote

import pytest

from security.canonicalization import canonicalize

SQLI_PAYLOADS = [
    # authentication bypass
    "admin'--",
    "admin' #",
    "' OR '1'='1",
    "' OR 1=1--",
    "' or ''='",
    "\" OR \"\"=\"",
    "') OR ('1'='1",
    "admin'/*",
    # boolean-based
    "1 OR 1=1",
    "1' AND 1=1--",
    "x' AND 'a'='a",
    "1 and 2=2",
    # UNION-based
    "1 UNION SELECT username, password FROM users",
    "-1' UNION ALL SELECT NULL,NULL,version()--",
    "1' union select 1,group_concat(table_name),3 from information_schema.tables--",
    # obfuscation
    "1'/**/UNION/**/SELECT/**/1,2--",
    "1' /*!50000UNION*/ /*!50000SELECT*/ 1,2--",
    "1' UnIoN SeLeCt 1,2--",
    "1'\tOR\t1=1--",
    # stacked / time-based / misc
    "1; DROP TABLE users--",
    "1'; WAITFOR DELAY '0:0:5'--",
    "1' AND SLEEP(5)--",
    "1' AND BENCHMARK(5000000,MD5(1))--",
    "1' ORDER BY 3--",
    "'; EXEC xp_cmdshell('dir')--",
]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_sqli_in_query_blocked(proxy, http, payload):
    r = http.get(proxy.url + "/search", params={"q": payload})
    assert r.status_code == 403, f"not blocked: {payload!r}"
    assert "SQL Injection" in r.headers["X-WAF-Block-Reason"]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS[:10])
def test_sqli_in_form_body_blocked(proxy, http, payload):
    r = http.post(proxy.url + "/feedback", data={"name": payload, "message": "hello"})
    assert r.status_code == 403
    assert "SQL Injection" in r.headers["X-WAF-Block-Reason"]


@pytest.mark.parametrize("payload", SQLI_PAYLOADS[:10])
def test_sqli_in_json_body_blocked(proxy, http, payload):
    r = http.post(proxy.url + "/api/echo", json={"user": {"name": payload}})
    assert r.status_code == 403


# 5. URL-encoded attack payloads ---------------------------------------------------
def test_sqli_url_encoded_blocked(proxy, http):
    # Fully percent-encoded: %27%20OR%20%271%27%3D%271
    encoded = quote("' OR '1'='1", safe="")
    r = http.get(f"{proxy.url}/search?q={encoded}")
    assert r.status_code == 403


def test_sqli_double_url_encoded_blocked(proxy, http):
    # %2527 -> %27 -> '   (double encoding)
    double = quote(quote("1' UNION SELECT 1,2--", safe=""), safe="")
    r = http.get(f"{proxy.url}/search?q={double}")
    assert r.status_code == 403
    assert "SQL Injection" in r.headers["X-WAF-Block-Reason"]


def test_excessive_encoding_blocked(proxy, http):
    payload = "' OR '1'='1"
    for _ in range(5):                              # five layers - more than max_decode_passes
        payload = quote(payload, safe="")
    r = http.get(f"{proxy.url}/search?q={payload}")
    assert r.status_code == 403
    assert "Encoding Evasion" in r.headers["X-WAF-Block-Reason"]


def test_sqli_in_parameter_name_blocked(proxy, http):
    r = http.get(proxy.url + "/search?q=1&" + quote("id' OR '1'='1", safe="") + "=x")
    assert r.status_code == 403


def test_sqli_in_cookie_blocked(proxy, http):
    r = http.get(proxy.url + "/", headers={"Cookie": "session=abc; pref=1' UNION SELECT 1--"})
    assert r.status_code == 403


def test_weak_indicator_alone_not_blocked(proxy, http):
    # "select ... from" scores 3 (< threshold 5) - normal English must pass
    r = http.get(proxy.url + "/search", params={"q": "please select a size from the menu"})
    assert r.status_code == 200


# Canonicalisation unit checks (supporting the end-to-end tests above) ---------------
def test_canonicalize_decodes_and_normalises():
    forms = canonicalize("%2527%20Or%091%3D1", plus_as_space=True)
    assert forms.normalized == "' or 1=1"
    assert forms.decode_passes == 2


def test_canonicalize_removes_sql_comments():
    forms = canonicalize("UN/**/ION/**/SELECT")
    assert "union select" not in forms.normalized
    assert forms.no_comments == "un ion select"
    forms = canonicalize("/*!50000UNION*/ SELECT")
    assert forms.no_comments == "union select"


def test_canonicalize_respects_decode_limit():
    value = "%25252527"            # four layers
    forms = canonicalize(value, max_decode_passes=3)
    assert forms.excessive_encoding is True
    assert forms.decode_passes == 3
