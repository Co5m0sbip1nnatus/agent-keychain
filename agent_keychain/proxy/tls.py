"""
The one TLS setting for every request that carries a key.

Verification is always on. What counts as a trusted server comes from the
operating system's own trust store (the one the browser uses), through the
truststore package. Python's default instead reads a certificate file that
some Python installs do not ship (python.org's macOS installer leaves it for
the user to add), and without it every server fails verification.

AGENT_KEYCHAIN_CA_BUNDLE may add trust roots to that set; it never replaces
it and never turns verification off. On macOS an added root must be a CA
certificate (basicConstraints CA:TRUE); a bare self-signed server certificate
is not accepted as one.
"""

import os
import ssl

import truststore


def outbound_context() -> ssl.SSLContext:
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    extra = os.environ.get("AGENT_KEYCHAIN_CA_BUNDLE")
    if extra:
        ctx.load_verify_locations(cafile=extra)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
