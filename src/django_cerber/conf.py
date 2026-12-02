"""
These are the available settings.

All attributes prefixed ``CERBER_*`` can be overridden from your Django
project's settings module by defining a setting with the same name.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from django.conf import settings as django_settings

# All attributes accessed with this prefix are possible to overwrite
# through django.conf.settings.
SETTINGS_PREFIX = "CERBER_"


@dataclass(frozen=True)
class AppSettings:
    """Access this instance as `.conf.app_settings`."""

    CERBER_ENABLED: bool = True
    """Whether login checks are performed at all."""

    CERBER_WINDOW: timedelta = timedelta(hours=1)
    """A country change faster than this is treated as impossible travel."""

    CERBER_COUNTRY_SOURCES: tuple[str, ...] = ("cloudflare",)
    """
    Where the client's country comes from, tried in order until one knows it.

    ``"cloudflare"`` reads the ``CF-IPCountry`` header, ``"geoip"`` looks the
    client IP up in ``CERBER_GEOIP_DATABASE``. E.g. ``("cloudflare", "geoip")``
    uses GeoIP as a fallback when the request didn't come through Cloudflare.
    """

    CERBER_GEOIP_DATABASE: str | None = None
    """
    Path to a MaxMind GeoIP2/GeoLite2 (or DB-IP) Country or City ``.mmdb`` file.

    Required by the ``"geoip"`` source; needs ``pip install django-cerber[geoip]``.
    """

    CERBER_PROXY_IP_HEADER: str | None = None
    """
    Header set by *your* reverse proxy with the address it received the request
    from, e.g. ``"X-Forwarded-For"`` or ``"X-Real-IP"``. ``None`` = use
    ``REMOTE_ADDR``.

    Only set this when every request goes through that proxy, otherwise clients
    can forge it.
    """

    CERBER_PROXY_COUNT: int = 1
    """
    Number of your own proxies that append to ``CERBER_PROXY_IP_HEADER``.

    For a comma separated list such as ``X-Forwarded-For: client, proxy1``, the
    address is taken this many entries from the right; anything further left
    was sent by the client and is ignored.
    """

    CERBER_VERIFY_CLOUDFLARE_IP: bool = True
    """Trust Cloudflare's headers only when the peer address is a Cloudflare IP."""

    CERBER_BLOCKED_COUNTRIES: tuple[str, ...] = ()
    """
    ISO-3166 alpha-2 codes whose logins are always blocked, e.g. ``("RU", "KP")``.

    Takes precedence over everything else, including impossible-travel
    exceptions. Use ``"T1"`` here to block Tor via Cloudflare as well.
    """

    CERBER_BLOCK_TOR: bool = False
    """Block logins from Tor exit nodes (Cloudflare reports them as ``T1``)."""

    CERBER_LOGOUT_ALL_SESSIONS: bool = True
    """On a blocked login, also end every other session of that user."""

    CERBER_REDIRECT_URL: str | None = None
    """Where blocked browser logins are redirected. Defaults to ``LOGIN_URL``."""

    def __getattribute__(self, __name: str) -> Any:
        """
        Check if a Django project settings should override the app default.

        In order to avoid returning any random properties of the django settings,
        we inspect the prefix firstly.
        """
        if __name.startswith(SETTINGS_PREFIX) and hasattr(django_settings, __name):
            return getattr(django_settings, __name)

        return super().__getattribute__(__name)


app_settings = AppSettings()
