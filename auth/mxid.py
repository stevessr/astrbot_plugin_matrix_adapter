"""Matrix user ID comparison."""

from urllib.parse import urlsplit


def is_same_user(configured: str, actual: str) -> bool:
    """Compare a configured user with a full MXID, ignoring an omitted domain.

    Password login also accepts a bare localpart, so a configuration such as
    ``bot`` can name ``@bot:example.org``. It says nothing about the domain,
    which callers have to confirm with a saved session or ``is_local_user``.
    """
    if configured == actual:
        return True
    if configured.startswith("@") or ":" in configured:
        return False
    return actual.startswith(f"@{configured}:")


def is_local_user(user_id: str, homeserver: str) -> bool:
    """Whether the homeserver URL is on the user's domain or a subdomain of it.

    Delegation allows unrelated hosts, so False only means the URL alone cannot
    confirm the domain.
    """
    url = homeserver if "://" in homeserver else f"//{homeserver}"
    host = urlsplit(url).hostname
    domain = urlsplit(f"//{user_id.partition(':')[2]}").hostname
    if not host or not domain:
        return False
    return host == domain or host.endswith(f".{domain}")


__all__ = ["is_local_user", "is_same_user"]
