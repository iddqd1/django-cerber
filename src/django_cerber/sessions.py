"""
Force-logout helpers.

Sessions are found through the session keys recorded in :class:`LoginEvent`,
so this works with any server-side session backend (db, cache, cached_db,
file). Logins that happened before Cerber was enabled, and cookie-based
sessions (``signed_cookies``), can't be ended this way.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from datetime import timedelta
from importlib import import_module
from typing import Any

from django.conf import settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.sessions.backends.base import SessionBase
from django.utils import timezone

from .models import LoginEvent

logger = logging.getLogger("django_cerber")


def _session_store() -> type[SessionBase]:
    store: type[SessionBase] = import_module(settings.SESSION_ENGINE).SessionStore
    return store


def _recent_session_keys(user_ids: Iterable[Any] | None) -> list[str]:
    since = timezone.now() - timedelta(seconds=settings.SESSION_COOKIE_AGE)
    events = LoginEvent.objects.filter(created__gte=since).exclude(session_key="")
    if user_ids is not None:
        events = events.filter(user_id__in=list(user_ids))
    # order_by() drops Meta.ordering, otherwise DISTINCT would include "created"
    return list(events.order_by().values_list("session_key", flat=True).distinct())


def _end_sessions(keys: Iterable[str], keep_session_key: str | None) -> int:
    store = _session_store()
    ended = 0
    for key in keys:
        if keep_session_key and key == keep_session_key:
            continue
        session = store(session_key=key)
        if session.exists(key):
            session.delete()
            ended += 1
    return ended


def logout_users(
    user_ids: Iterable[Any], *, keep_session_key: str | None = None
) -> int:
    """
    End every session of the given users. Returns the number of sessions ended.

    ``keep_session_key`` is left alone, e.g. the session of the admin doing it.
    """
    user_ids = list(user_ids)
    ended = _end_sessions(_recent_session_keys(user_ids), keep_session_key)
    logger.info("Logged out users=%s, %d session(s) ended", user_ids, ended)
    return ended


def logout_user(user: AbstractBaseUser, *, keep_session_key: str | None = None) -> int:
    """End every session of ``user``. Returns the number of sessions ended."""
    return logout_users([user.pk], keep_session_key=keep_session_key)


def logout_all_users(*, keep_session_key: str | None = None) -> int:
    """End the sessions of all users. Returns the number of sessions ended."""
    ended = _end_sessions(_recent_session_keys(None), keep_session_key)
    logger.warning("Logged out ALL users, %d session(s) ended", ended)
    return ended
