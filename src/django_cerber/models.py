from __future__ import annotations

from datetime import datetime
from typing import Any

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from model_utils.models import TimeStampedModel


class LoginEvent(TimeStampedModel):
    """One row per login attempt that reached ``django.contrib.auth.login()``."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="login_events",
        verbose_name=_("user"),
    )
    country = models.CharField(
        _("country"),
        max_length=2,
        blank=True,
        help_text=_("ISO-3166 alpha-2 code from the CF-IPCountry header."),
    )
    ip = models.GenericIPAddressField(_("IP address"), null=True, blank=True)
    session_key = models.CharField(_("session key"), max_length=40, blank=True)
    user_agent = models.CharField(_("user agent"), max_length=255, blank=True)
    blocked = models.BooleanField(_("blocked"), default=False)
    reason = models.CharField(_("reason"), max_length=32, blank=True)

    class Meta:
        """Newest first; indexed for "last login of user" lookups."""

        ordering = ("-created",)
        indexes = (models.Index(fields=("user", "-created")),)
        verbose_name = _("login event")
        verbose_name_plural = _("login events")

    def __str__(self) -> str:
        """Short human readable summary."""
        status = f"BLOCKED ({self.reason})" if self.blocked else "ok"
        return (
            f"{self.user} {self.country or '??'} {self.created:%Y-%m-%d %H:%M} {status}"
        )


class ImpossibleTravelExceptionQuerySet(models.QuerySet["ImpossibleTravelException"]):
    """Query helpers for :class:`ImpossibleTravelException`."""

    def active(self, at: datetime | None = None) -> ImpossibleTravelExceptionQuerySet:
        """Exceptions that haven't expired at ``at`` (default: now)."""
        at = at or timezone.now()
        return self.filter(Q(valid_until__isnull=True) | Q(valid_until__gt=at))


class ImpossibleTravelException(TimeStampedModel):
    """
    Lets a user switch to/from ``country`` without an impossible-travel block.

    Use it for users whose apparent country legitimately jumps, e.g. a Zscaler
    or VPN egress node in another country, or a planned business trip.
    The exception applies when either the previous or the new login is in
    ``country``, so the user can also switch back.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="impossible_travel_exceptions",
        verbose_name=_("user"),
    )
    country = models.CharField(
        _("country"),
        max_length=2,
        help_text=_("ISO-3166 alpha-2 code, e.g. SG."),
    )
    valid_until = models.DateTimeField(
        _("valid until"),
        null=True,
        blank=True,
        help_text=_("Leave empty for a permanent exception."),
    )
    note = models.CharField(_("note"), max_length=255, blank=True)

    objects = ImpossibleTravelExceptionQuerySet.as_manager()

    class Meta:
        """One exception per user and country."""

        constraints = (
            models.UniqueConstraint(
                fields=("user", "country"), name="cerber_unique_user_country"
            ),
        )
        verbose_name = _("impossible travel exception")
        verbose_name_plural = _("impossible travel exceptions")

    def __str__(self) -> str:
        """Short human readable summary."""
        until = f" until {self.valid_until:%Y-%m-%d}" if self.valid_until else ""
        return f"{self.user} {self.country}{until}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Normalise the country code to upper case."""
        self.country = self.country.strip().upper()
        super().save(*args, **kwargs)
