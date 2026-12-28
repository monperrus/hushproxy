"""The certificate authority of the proxy, valid for the decrypted hosts only."""

from __future__ import annotations

import datetime
import os
from collections.abc import Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

YEARS = 5


def ensure_ca(directory: Path, hosts: Sequence[str]) -> bytes:
    """Create the CA unless one for the same hosts exists. Returns its certificate (PEM).

    Its name constraints make programs refuse a certificate it signs for any other host, so a stolen
    key can pose as these hosts only.
    """
    path = directory / "mitmproxy-ca.pem"
    if path.exists():
        certificate = x509.load_pem_x509_certificate(path.read_bytes())
        limits = certificate.extensions.get_extension_for_class(x509.NameConstraints).value
        now = datetime.datetime.now(datetime.UTC)
        month = datetime.timedelta(days=30)
        names = {name.value for name in limits.permitted_subtrees or ()}
        if names == set(hosts) and certificate.not_valid_after_utc > now + month:
            return certificate.public_bytes(serialization.Encoding.PEM)
    return _create(path, hosts)


def _create(path: Path, hosts: Sequence[str]) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hushproxy (this machine only)")])
    now = datetime.datetime.now(datetime.UTC)
    identifier = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    usage = x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365 * YEARS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(identifier, critical=False)
        .add_extension(
            x509.NameConstraints([x509.DNSName(host) for host in hosts], None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    write_private(path, private + pem)
    return pem


def write_private(path: Path, content: bytes) -> None:
    """Write a file that only its owner ever could read."""
    new = path.with_suffix(".new")
    new.unlink(missing_ok=True)
    descriptor = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(content)
    new.replace(path)
