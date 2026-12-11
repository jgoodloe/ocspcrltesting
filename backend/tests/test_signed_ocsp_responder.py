"""Positive-path integration tests against a real signing OCSP responder (#4).

Until now the signature/nonce/delegated-EKU paths were only exercised
negatively (unauthorized or malformed responses). These tests stand up a
local responder that returns properly signed responses and assert the
engine's verification machinery passes — and still fails when it must.
"""

from __future__ import annotations

import os

import pytest

from backend.tests.ocsp_responder import SignedOCSPResponder, build_pki
from ocsp_tester.monitor import OCSPMonitor
from ocsp_tester.ocsp_client import OCSPRequestSpec, send_ocsp_request


@pytest.fixture(scope="module")
def pki():
    return build_pki()


@pytest.fixture()
def cert_paths(pki, tmp_path):
    paths = {}
    for name, cert in (
        ("ca", pki.ca_cert),
        ("good", pki.good_leaf),
        ("revoked", pki.revoked_leaf),
        ("signer", pki.signer_cert),
        ("bad_signer", pki.bad_signer_cert),
    ):
        p = tmp_path / f"{name}.pem"
        p.write_bytes(pki.pem(cert))
        paths[name] = os.fspath(p)
    return paths


def _monitor():
    return OCSPMonitor(log_callback=lambda _msg: None)


def test_ca_signed_response_signature_verifies(pki, cert_paths):
    with SignedOCSPResponder(pki, signer="ca") as responder:
        assert _monitor().verify_ocsp_signature(
            cert_paths["good"], cert_paths["ca"], responder.url
        ) is True


def test_delegated_responder_with_eku_verifies(pki, cert_paths):
    with SignedOCSPResponder(pki, signer="delegated") as responder:
        assert _monitor().verify_ocsp_signature(
            cert_paths["good"], cert_paths["ca"], responder.url
        ) is True


def test_delegated_responder_without_eku_is_rejected(pki, cert_paths):
    with SignedOCSPResponder(pki, signer="delegated_no_eku") as responder:
        assert _monitor().verify_ocsp_signature(
            cert_paths["good"], cert_paths["ca"], responder.url
        ) is False


def test_designated_responder_eku_validation(pki, cert_paths):
    monitor = _monitor()
    good = monitor.validate_ca_designated_responder(cert_paths["signer"], cert_paths["ca"])
    assert good["has_ocsp_signing_eku"] is True
    assert good["issued_by_same_ca"] is True
    assert good["is_valid_designated_responder"] is True

    bad = monitor.validate_ca_designated_responder(cert_paths["bad_signer"], cert_paths["ca"])
    assert bad["has_ocsp_signing_eku"] is False
    assert bad["is_valid_designated_responder"] is False


def test_nonce_is_echoed_and_detected(pki):
    with SignedOCSPResponder(pki, signer="ca") as responder:
        info = send_ocsp_request(
            responder.url,
            OCSPRequestSpec(pki.good_leaf, pki.ca_cert, include_nonce=True),
            method="POST",
        )
    assert info.nonce_echoed is True


def test_revoked_status_round_trip(pki):
    from cryptography.x509 import ocsp as x509_ocsp

    with SignedOCSPResponder(pki, signer="ca") as responder:
        info = send_ocsp_request(
            responder.url,
            OCSPRequestSpec(pki.revoked_leaf, pki.ca_cert, include_nonce=False),
            method="POST",
        )
    parsed = x509_ocsp.load_der_ocsp_response(info.raw_der)
    assert parsed.response_status == x509_ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == x509_ocsp.OCSPCertStatus.REVOKED


def test_stale_response_window_is_detectable(pki):
    """Freshness: a stale thisUpdate/nextUpdate window must be visible to
    callers (next_update in the past) while the signature itself remains
    valid — staleness and authenticity are independent checks."""
    from datetime import datetime, timezone

    from cryptography.x509 import ocsp as x509_ocsp

    with SignedOCSPResponder(pki, signer="ca", stale=True) as responder:
        info = send_ocsp_request(
            responder.url,
            OCSPRequestSpec(pki.good_leaf, pki.ca_cert, include_nonce=False),
            method="POST",
        )
    parsed = x509_ocsp.load_der_ocsp_response(info.raw_der)
    assert parsed.response_status == x509_ocsp.OCSPResponseStatus.SUCCESSFUL
    next_update = parsed.next_update_utc if hasattr(parsed, "next_update_utc") else parsed.next_update
    assert next_update is not None
    if next_update.tzinfo is None:
        next_update = next_update.replace(tzinfo=timezone.utc)
    assert next_update < datetime.now(timezone.utc)
