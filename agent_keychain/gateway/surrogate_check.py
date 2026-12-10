"""
Registry membership check for the credential guard hook.

Reads candidate strings (one per line) on stdin and exits 0 only if every one
is a surrogate this machine's gateway issued. The hook uses it to let a file
that contains *only* our surrogates be read: a surrogate-shaped string that
is not in the registry is treated as a secret, so splicing the marker into a
real key does not evade the guard.
"""

import sys


def main() -> None:
    from agent_keychain.gateway.registry import Registry

    candidates = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
    if not candidates:
        sys.exit(1)
    try:
        registry = Registry()
    except Exception:
        sys.exit(1)
    ok = all(registry.is_registered_surrogate(c) for c in candidates)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
