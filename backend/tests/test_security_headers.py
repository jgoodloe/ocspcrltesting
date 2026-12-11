"""Security response headers (issue #33).

Every response — API, SPA shell, static assets, even errors — must carry the
baseline security headers, and HSTS must appear only for HTTPS traffic
(direct or via X-Forwarded-Proto) so plain-HTTP lab setups are never pinned.
"""

EXPECTED = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}


def _assert_baseline(response):
    for name, value in EXPECTED.items():
        assert response.headers.get(name) == value, name
    csp = response.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "permissions-policy" in response.headers


def test_api_response_has_security_headers(app_client):
    response = app_client.get("/api/health")
    assert response.status_code == 200
    _assert_baseline(response)


def test_error_response_has_security_headers(app_client):
    response = app_client.get("/api/does-not-exist")
    assert response.status_code == 404
    _assert_baseline(response)


def test_no_hsts_over_plain_http(app_client):
    response = app_client.get("/api/health")
    assert "strict-transport-security" not in response.headers


def test_hsts_when_forwarded_proto_https(app_client):
    response = app_client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    hsts = response.headers.get("strict-transport-security", "")
    assert hsts.startswith("max-age=")
    assert "includeSubDomains" in hsts
