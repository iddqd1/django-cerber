from __future__ import annotations

from typing import TYPE_CHECKING

from django.contrib import admin
from django.http import HttpRequest

from .actions import logout_all_users_action, logout_selected_users
from .models import ImpossibleTravelException, LoginEvent

if TYPE_CHECKING:
    _ModelAdmin = admin.ModelAdmin[LoginEvent]
    _ExceptionAdmin = admin.ModelAdmin[ImpossibleTravelException]
else:
    _ModelAdmin = _ExceptionAdmin = admin.ModelAdmin


@admin.register(LoginEvent)
class LoginEventAdmin(_ModelAdmin):
    """Audit log of logins."""

    list_display = ("id", "created", "user", "country", "ip", "blocked", "reason")
    list_filter = ("blocked", "reason", "country")
    search_fields = ("ip", "session_key")
    date_hierarchy = "created"
    raw_id_fields = ("user",)
    readonly_fields = ("created", "modified")
    actions = (logout_selected_users, logout_all_users_action)

    def has_add_permission(self, request: HttpRequest) -> bool:
        """Login events are created by the guard only."""
        return False


@admin.register(ImpossibleTravelException)
class ImpossibleTravelExceptionAdmin(_ExceptionAdmin):
    """Per-user countries that don't trigger impossible-travel blocks."""

    list_display = ("id", "user", "country", "valid_until", "note", "created")
    list_filter = ("country",)
    search_fields = ("country", "note")
    raw_id_fields = ("user",)
    readonly_fields = ("created", "modified")
    actions = (logout_selected_users, logout_all_users_action)
