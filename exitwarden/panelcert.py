"""The certificate of the panel's HTTPS: a self-signed certificate and its key in the state
directory, made with the openssl command when HTTPS is switched on and there is none, and its
SHA-256 fingerprint.

A browser warns about a self-signed certificate. The wizard, `exitwarden status` and the panel show
the fingerprint, so that a user can compare it with the one the browser shows before trusting the
connection. The key is readable by root only.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import socket
import ssl
import tempfile

from . import host
from .store import STATE_DIR

CERT_FILE = "panel-cert.pem"
KEY_FILE = "panel-key.pem"
DAYS = 3650                        # validity of a certificate that is made; a browser warns anyway


def cert_path() -> str:
    return os.path.join(STATE_DIR, CERT_FILE)


def key_path() -> str:
    return os.path.join(STATE_DIR, KEY_FILE)


def exists() -> bool:
    return os.path.isfile(cert_path()) and os.path.isfile(key_path())


def _subject_names() -> str:
    """The names the certificate is made for: this host's name (also with .local, as mDNS gives
    it) when it is one a certificate can carry, and the loopback addresses."""
    names = ["DNS:localhost", "IP:127.0.0.1", "IP:::1"]
    hostname = socket.gethostname()
    if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", hostname or ""):
        names[:0] = [f"DNS:{hostname}"] + ([] if "." in hostname else [f"DNS:{hostname}.local"])
    return ",".join(names)


def create() -> None:
    """Make a self-signed certificate and its key with openssl: an EC P-256 key, with the key
    file's mode 600. Both are made in a private directory and moved into place when they are
    complete. Raises RuntimeError with the reason when they cannot be made."""
    binary = shutil.which("openssl")
    if not binary:
        raise RuntimeError("the openssl command is not installed (install the openssl package), so no "
                           "certificate can be made")
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    work = tempfile.mkdtemp(prefix=".panel-cert-", dir=STATE_DIR)
    try:
        key, cert = os.path.join(work, KEY_FILE), os.path.join(work, CERT_FILE)
        done = host.run([binary, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                         "-nodes", "-sha256", "-days", str(DAYS), "-subj", "/CN=exitwarden panel",
                         "-addext", "subjectAltName=" + _subject_names(), "-keyout", key, "-out", cert])
        if done.returncode != 0 or not (os.path.isfile(key) and os.path.isfile(cert)):
            reason = (done.stderr or done.stdout or "").strip().splitlines()
            raise RuntimeError("openssl could not make the certificate" + (f": {reason[-1]}" if reason else ""))
        os.chmod(key, 0o600)
        os.chmod(cert, 0o644)
        _der(cert)
        os.replace(key, key_path())
        os.replace(cert, cert_path())
    except OSError as e:
        raise RuntimeError(f"the certificate could not be stored: {e}") from None
    except ValueError as e:
        raise RuntimeError(str(e)) from None
    finally:
        shutil.rmtree(work, ignore_errors=True)


def ensure() -> None:
    """Make the certificate and key when either is missing; see create."""
    if not exists():
        create()


def _der(path: str) -> bytes:
    """The certificate in the PEM file `path`, in DER; ValueError when the file holds none."""
    with open(path, encoding="ascii", errors="replace") as f:
        found = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", f.read(), re.S)
    if not found:
        raise ValueError(f"{path} does not hold a certificate")
    return ssl.PEM_cert_to_DER_cert(found.group(0))


def fingerprint() -> str:
    """The SHA-256 fingerprint of the certificate, written as browsers show it (pairs of hex digits
    separated by colons), or "" when there is no certificate."""
    try:
        digest = hashlib.sha256(_der(cert_path())).hexdigest().upper()
    except (OSError, ValueError):
        return ""
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def server_context() -> ssl.SSLContext:
    """A TLS context with the certificate, which is made first when there is none. Raises
    RuntimeError, OSError or ssl.SSLError when it cannot be had."""
    ensure()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_path(), key_path())
    return context


def panel_address(webui: dict) -> tuple:
    """The panel's address as the wizard and `exitwarden status` show it, and the fingerprint of
    the certificate when the panel serves HTTPS ("" when it does not)."""
    https = bool(webui.get("https"))
    address = f"{'https' if https else 'http'}://<address of this host>:{webui.get('port', 8088)}"
    return address, fingerprint() if https else ""
