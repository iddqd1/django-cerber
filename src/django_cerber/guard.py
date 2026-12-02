"""
Impossible-travel check at login.

The client's country comes from Cloudflare's ``CF-IPCountry`` header and/or a
local GeoIP2 database, see ``CERBER_COUNTRY_SOURCES``.

Example: a user logs in from SG at 10:00, then logs in from PL at 10:05.
The PL login is rejected and every session of that user (including SG) is ended.

Configure it with the ``CERBER_*`` settings, see :mod:`django_cerber.conf`.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from datetime import datetime
from functools import lru_cache
from typing import Any

from django.contrib.auth import logout
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.signals import user_logged_in
from django.core.exceptions import ImproperlyConfigured
from django.dispatch import Signal, receiver
from django.http import HttpRequest
from django.utils import timezone

from .conf import app_settings
from .models import ImpossibleTravelException, LoginEvent
from .sessions import logout_user

logger = logging.getLogger("django_cerber")

# Fired when a login is blocked.
# kwargs: request, user, previous (LoginEvent | None), current (LoginEvent)
# Hook it to send an alert e-mail / SIEM event / Slack message.
suspicious_login = Signal()

UNKNOWN_COUNTRIES = frozenset({"", "XX"})  # XX = Cloudflare couldn't tell
# Tor ("T1") is kept: it is only reported by Cloudflare.
TOR = "T1"
# LoginEvent.reason for a country jump allowed by an ImpossibleTravelException.
EXEMPTED = "impossible_travel_exempted"

# https://www.cloudflare.com/ips/ - re-check occasionally, the list changes rarely.
CLOUDFLARE_RANGES = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)
_CF_NETWORKS = tuple(ipaddress.ip_network(r) for r in CLOUDFLARE_RANGES)


@lru_cache(maxsize=4096)
def is_cloudflare_ip(ip: str | None) -> bool:
    """Whether ``ip`` belongs to one of Cloudflare's published ranges."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CF_NETWORKS)


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def get_peer_ip(request: HttpRequest) -> str | None:
    """
    Address the request reached your infrastructure from.

    That is ``REMOTE_ADDR``, or the address your reverse proxy reports in
    ``CERBER_PROXY_IP_HEADER``. Behind Cloudflare this is a Cloudflare IP.
    """
    remote_addr = request.META.get("REMOTE_ADDR")
    header = app_settings.CERBER_PROXY_IP_HEADER
    if not header:
        return remote_addr
    count = app_settings.CERBER_PROXY_COUNT
    if count < 1:
        raise ImproperlyConfigured("CERBER_PROXY_COUNT must be at least 1.")
    entries = [e for e in request.headers.get(header, "").split(",") if e.strip()]
    if len(entries) < count:
        logger.warning(
            "Missing or short %s header (%d < %d entries) from %s",
            header,
            len(entries),
            count,
            remote_addr,
        )
        return remote_addr
    return _valid_ip(entries[-count]) or remote_addr


def _behind_cloudflare(request: HttpRequest) -> bool:
    """Whether Cloudflare's headers on this request can be trusted."""
    if not app_settings.CERBER_VERIFY_CLOUDFLARE_IP:
        return True
    return is_cloudflare_ip(get_peer_ip(request))


def country_from_cloudflare(request: HttpRequest) -> str | None:
    """Country code from the ``CF-IPCountry`` header, if it can be trusted."""
    country = request.headers.get("CF-IPCountry", "").strip().upper()
    if not country:
        return None
    if not _behind_cloudflare(request):
        # Without this check anyone can send "CF-IPCountry: SG" straight to origin.
        logger.warning(
            "Ignoring CF-IPCountry=%s from non-Cloudflare address %s",
            country,
            get_peer_ip(request),
        )
        return None
    return country


@lru_cache(maxsize=4)
def _geoip_reader(path: str) -> Any:
    try:
        import geoip2.database
    except ImportError as exc:
        raise ImproperlyConfigured(
            "The 'geoip' country source needs the geoip2 package: "
            "pip install 'django-cerber[geoip]'."
        ) from exc
    return geoip2.database.Reader(path)


def country_from_geoip(request: HttpRequest) -> str | None:
    """Country code looked up in a MaxMind / DB-IP ``.mmdb`` database."""
    path = app_settings.CERBER_GEOIP_DATABASE
    if not path:
        raise ImproperlyConfigured(
            "Set CERBER_GEOIP_DATABASE to a GeoIP2/GeoLite2 Country or City "
            ".mmdb file to use the 'geoip' country source."
        )
    ip = get_client_ip(request)
    if not ip:
        return None
    reader = _geoip_reader(str(path))
    from geoip2.errors import AddressNotFoundError

    try:
        response = reader.country(ip)
    except (AddressNotFoundError, ValueError):  # private/unknown or invalid IP
        return None
    code = response.country.iso_code
    return code.upper() if code else None


COUNTRY_SOURCES: dict[str, Callable[[HttpRequest], str | None]] = {
    "cloudflare": country_from_cloudflare,
    "geoip": country_from_geoip,
}


def get_country(request: HttpRequest) -> str | None:
    """
    Country code of the client, or None if it can't be determined.

    Sources from ``CERBER_COUNTRY_SOURCES`` are tried in order; the first one
    that knows the country wins.
    """
    for name in app_settings.CERBER_COUNTRY_SOURCES:
        try:
            source = COUNTRY_SOURCES[name]
        except KeyError:
            raise ImproperlyConfigured(
                f"Unknown CERBER_COUNTRY_SOURCES entry {name!r}; "
                f"choose from {sorted(COUNTRY_SOURCES)}."
            ) from None
        country = source(request)
        if country and country not in UNKNOWN_COUNTRIES:
            return country
    return None


def get_client_ip(request: HttpRequest) -> str | None:
    """
    Real client IP.

    ``CF-Connecting-IP`` is trusted only behind Cloudflare, otherwise this is
    :func:`get_peer_ip`.
    """
    if "cloudflare" in app_settings.CERBER_COUNTRY_SOURCES and _behind_cloudflare(
        request
    ):
        cf_ip = _valid_ip(request.headers.get("CF-Connecting-IP", ""))
        if cf_ip:
            return cf_ip
    return get_peer_ip(request)


def blocked_countries() -> frozenset[str]:
    """``CERBER_BLOCKED_COUNTRIES`` normalised to upper-case ISO codes."""
    return frozenset(c.strip().upper() for c in app_settings.CERBER_BLOCKED_COUNTRIES)


def has_travel_exception(
    user: AbstractBaseUser, countries: set[str], at: datetime | None = None
) -> bool:
    """Whether ``user`` has an active exception for any of ``countries``."""
    return (
        ImpossibleTravelException.objects.active(at)
        .filter(user_id=user.pk, country__in=countries)
        .exists()
    )


def check_login(request: HttpRequest, user: AbstractBaseUser) -> bool:
    """
    Record the login and decide whether to allow it.

    Returns True if allowed. If blocked, logs the request out, ends the user's
    other sessions and sets ``request.cerber_blocked = <reason>``.

    Called automatically for session logins (``user_logged_in``). For JWT/token
    endpoints that don't call ``auth.login()``, call it yourself and return 403
    on False.
    """
    now = timezone.now()
    country = get_country(request)
    session = getattr(request, "session", None)

    previous = (
        LoginEvent.objects.filter(user_id=user.pk, blocked=False)
        .exclude(country__in=UNKNOWN_COUNTRIES | {TOR})
        .order_by("-created")
        .first()
    )

    reason = ""
    if country and country in blocked_countries():
        # Hard block: no exception, window or other setting can allow it.
        reason = "blocked_country"
    elif country == TOR:
        if app_settings.CERBER_BLOCK_TOR:
            reason = "tor"
    elif (
        country
        and country not in UNKNOWN_COUNTRIES
        and previous is not None
        and previous.country != country
        and now - previous.created < app_settings.CERBER_WINDOW
    ):
        reason = "impossible_travel"
        if has_travel_exception(user, {country, previous.country}, now):
            logger.info(
                "Allowed login user=%s %s -> %s: impossible-travel exception",
                user.pk,
                previous.country,
                country,
            )
            reason = EXEMPTED

    blocked = bool(reason) and reason != EXEMPTED
    event = LoginEvent.objects.create(
        user_id=user.pk,
        created=now,
        modified=now,
        country=country or "",
        ip=get_client_ip(request),
        session_key=(session.session_key or "") if session is not None else "",
        user_agent=request.headers.get("User-Agent", "")[:255],
        blocked=blocked,
        reason=reason,
    )

    if not blocked:
        return True

    logger.warning(
        "Blocked login user=%s reason=%s %s@%s -> %s@%s (%.0fs apart) ip=%s",
        user.pk,
        reason,
        previous.country if previous else "-",
        previous.created.isoformat() if previous else "-",
        country,
        now.isoformat(),
        (now - previous.created).total_seconds() if previous else -1,
        event.ip,
    )
    suspicious_login.send(
        sender=LoginEvent, request=request, user=user, previous=previous, current=event
    )

    if app_settings.CERBER_LOGOUT_ALL_SESSIONS:
        logout_user(user)
    if session is not None:
        logout(request)
    request.cerber_blocked = reason  # type: ignore[attr-defined]
    return False


@receiver(user_logged_in, dispatch_uid="django_cerber_check_login")
def _on_user_logged_in(
    sender: Any, request: HttpRequest | None, user: AbstractBaseUser, **kwargs: Any
) -> None:
    if request is not None and app_settings.CERBER_ENABLED:
        check_login(request, user)
