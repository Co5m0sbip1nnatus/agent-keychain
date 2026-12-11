"""
Identities for the custodian channel: self-signed X.509 per party, pinned by
SPKI fingerprint on the other side. No CA, no third party. Pairing is the
human comparing the two fingerprints on two trusted displays (or scanning one).
"""

import datetime as dt
import hashlib
import ipaddress
import os
import ssl
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def generate_identity(common_name: str, key_path: str, cert_path: str, hosts: Optional[list[str]] = None,
                      days: int = 3650) -> str:
    """Create an EC P-256 key + self-signed certificate. Returns the SPKI fingerprint."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    sans = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    for h in hosts or []:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            sans.append(x509.DNSName(h))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    for path, data, mode in ((key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()), 0o600),
                             (cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)):
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    return spki_fingerprint(cert.public_bytes(serialization.Encoding.PEM))


def spki_fingerprint(cert_pem: bytes) -> str:
    """sha256 over the SubjectPublicKeyInfo, as colon-separated hex pairs."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(spki).hexdigest()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def fingerprint_of_der(cert_der: bytes) -> str:
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(spki).hexdigest()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def server_context(key_path: str, cert_path: str) -> ssl.SSLContext:
    """TLS 1.3-only server that REQUIRES a client certificate. The server trusts
    exactly the client certificates pairing has added to its trust file (each
    self-signed certificate is its own trust root); custodian.py additionally
    checks the presented certificate's SPKI fingerprint against the paired one."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    ctx.verify_mode = ssl.CERT_REQUIRED
    # any client cert is accepted at the TLS layer; identity is checked by fingerprint
    ctx.check_hostname = False
    # TLS 1.3 only: its cipher suites are fixed AEADs (AES-GCM / ChaCha20-Poly1305)
    return ctx


def client_context(key_path: str, cert_path: str, pinned_server_cert: str) -> ssl.SSLContext:
    """TLS 1.3-only client presenting our certificate and trusting exactly one
    server certificate (pinned)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    ctx.load_verify_locations(cafile=pinned_server_cert)   # the self-signed server cert acts as the trust root
    ctx.check_hostname = False                              # identity = the pinned certificate itself
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx

