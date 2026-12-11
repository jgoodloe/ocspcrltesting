"""A real, signing OCSP responder for integration tests (issue #4).

Builds a small PKI (CA, delegated signers with and without the
id-kp-OCSPSigning EKU, good/revoked leaves) and serves properly signed
OCSP responses over HTTP, echoing any request nonce — so the engine's
signature-verification, nonce and delegated-responder paths can be
asserted positively instead of only via unauthorized/malformed inputs.
"""

from __future__ import annotations

import base64
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _key_usage(*, ca=False):
    # Delegated OCSP signers need digitalSignature (RFC 6960 §4.2.2.2); the
    # CA additionally needs keyCertSign/cRLSign and signs responses directly
    # in "ca" mode, so it carries digitalSignature too.
    return x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False,
        key_cert_sign=ca, crl_sign=ca,
        encipher_only=False, decipher_only=False,
    )


def _cert(subject_cn, issuer_name, public_key, sign_key, *, ca=False, eku=None, days=365):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(_key_usage(ca=ca), critical=True)
    )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return builder.sign(sign_key, hashes.SHA256())


@dataclass
class ResponderPKI:
    ca_key: object
    ca_cert: x509.Certificate
    signer_key: object  # delegated signer WITH id-kp-OCSPSigning
    signer_cert: x509.Certificate
    bad_signer_key: object  # delegated signer WITHOUT the EKU
    bad_signer_cert: x509.Certificate
    good_leaf: x509.Certificate
    revoked_leaf: x509.Certificate
    revoked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) - timedelta(days=3))

    def pem(self, cert: x509.Certificate) -> bytes:
        return cert.public_bytes(serialization.Encoding.PEM)


def build_pki() -> ResponderPKI:
    ca_key = _key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Signed Responder Test CA")])
    ca_cert = _cert("Signed Responder Test CA", ca_name, ca_key.public_key(), ca_key, ca=True)

    signer_key = _key()
    signer_cert = _cert(
        "Delegated OCSP Signer", ca_name, signer_key.public_key(), ca_key,
        eku=[ExtendedKeyUsageOID.OCSP_SIGNING],
    )
    bad_signer_key = _key()
    bad_signer_cert = _cert(
        "Rogue Signer (no OCSPSigning EKU)", ca_name, bad_signer_key.public_key(), ca_key,
        eku=[ExtendedKeyUsageOID.SERVER_AUTH],
    )
    good_key, revoked_key = _key(), _key()
    good_leaf = _cert("Good Leaf", ca_name, good_key.public_key(), ca_key, days=90)
    revoked_leaf = _cert("Revoked Leaf", ca_name, revoked_key.public_key(), ca_key, days=90)
    return ResponderPKI(ca_key, ca_cert, signer_key, signer_cert,
                        bad_signer_key, bad_signer_cert, good_leaf, revoked_leaf)


class SignedOCSPResponder:
    """Threaded HTTP responder returning signed OCSP responses.

    ``signer``: "ca" (CA signs directly), "delegated" (EKU signer, cert
    embedded) or "delegated_no_eku" (rogue signer, cert embedded).
    ``stale``: serve a thisUpdate/nextUpdate window entirely in the past,
    for freshness checks.
    """

    def __init__(self, pki: ResponderPKI, signer: str = "ca", stale: bool = False):
        self.pki = pki
        self.signer = signer
        self.stale = stale
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep pytest output clean
                pass

            def _respond(self, der_request: bytes):
                body = outer.build_response(der_request)
                self.send_response(200)
                self.send_header("Content-Type", "application/ocsp-response")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                self._respond(self.rfile.read(length))

            def do_GET(self):
                # RFC 6960 A.1: GET {url}/{url-encoded base64 of the DER request}
                encoded = unquote(self.path.lstrip("/"))
                self._respond(base64.b64decode(encoded))

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    # -- lifecycle ---------------------------------------------------------
    def __enter__(self) -> "SignedOCSPResponder":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    # -- response building ---------------------------------------------------
    def build_response(self, der_request: bytes) -> bytes:
        pki = self.pki
        request = ocsp.load_der_ocsp_request(der_request)
        now = datetime.now(timezone.utc)
        if self.stale:
            this_update, next_update = now - timedelta(days=10), now - timedelta(days=3)
        else:
            this_update, next_update = now - timedelta(minutes=1), now + timedelta(days=4)

        revoked = request.serial_number == pki.revoked_leaf.serial_number
        subject = pki.revoked_leaf if revoked else pki.good_leaf
        builder = ocsp.OCSPResponseBuilder().add_response(
            cert=subject,
            issuer=pki.ca_cert,
            algorithm=request.hash_algorithm,
            cert_status=ocsp.OCSPCertStatus.REVOKED if revoked else ocsp.OCSPCertStatus.GOOD,
            this_update=this_update,
            next_update=next_update,
            revocation_time=pki.revoked_at if revoked else None,
            revocation_reason=x509.ReasonFlags.key_compromise if revoked else None,
        )

        if self.signer == "ca":
            sign_cert, sign_key = pki.ca_cert, pki.ca_key
        elif self.signer == "delegated":
            sign_cert, sign_key = pki.signer_cert, pki.signer_key
            builder = builder.certificates([pki.signer_cert])
        elif self.signer == "delegated_no_eku":
            sign_cert, sign_key = pki.bad_signer_cert, pki.bad_signer_key
            builder = builder.certificates([pki.bad_signer_cert])
        else:  # pragma: no cover - guard against typos in tests
            raise ValueError(f"unknown signer {self.signer!r}")
        builder = builder.responder_id(ocsp.OCSPResponderEncoding.NAME, sign_cert)

        nonce: Optional[bytes] = None
        try:
            nonce = request.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
        except x509.ExtensionNotFound:
            pass
        if nonce is not None:
            builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)

        return builder.sign(sign_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
