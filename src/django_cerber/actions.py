"""
Admin actions for logging users out.

They are already on the Cerber admin pages. To have them on your user admin
too::

    from django_cerber.actions import logout_all_users_action, logout_selected_users

    class MyUserAdmin(UserAdmin):
        actions = [logout_selected_users, logout_all_users_action]
"""

from __future__ import annotations

from typing import Any

from django.contrib import admin, messages
from django.contrib.admin import helpers
from django.contrib.auth import get_user_model
from django.db.models import QuerySet
from django.http import HttpRequest
from django.template.response import TemplateResponse
from django.utils.translation import gettext_lazy as _
from django.utils.translation import ngettext

from .sessions import logout_all_users, logout_users

CONFIRM_TEMPLATE = "admin/django_cerber/logout_all_confirmation.html"


def _current_session_key(request: HttpRequest) -> str | None:
    session = getattr(request, "session", None)
    return session.session_key if session is not None else None


def _user_ids(queryset: QuerySet[Any]) -> list[Any]:
    """User PKs from a queryset of users or of objects with a ``user`` FK."""
    if issubclass(queryset.model, get_user_model()):
        return list(queryset.values_list("pk", flat=True))
    return list(queryset.order_by().values_list("user_id", flat=True).distinct())


@admin.action(description=_("Log out selected users"), permissions=["change"])
def logout_selected_users(
    modeladmin: admin.ModelAdmin[Any], request: HttpRequest, queryset: QuerySet[Any]
) -> None:
    """End every session of the selected users (or the users of the rows)."""
    user_ids = _user_ids(queryset)
    ended = logout_users(user_ids, keep_session_key=_current_session_key(request))
    modeladmin.message_user(
        request,
        ngettext(
            "Logged out %(users)d user(s), %(count)d session ended.",
            "Logged out %(users)d user(s), %(count)d sessions ended.",
            ended,
        )
        % {"users": len(user_ids), "count": ended},
        messages.SUCCESS,
    )


@admin.action(description=_("Log out ALL users"), permissions=["change"])
def logout_all_users_action(
    modeladmin: admin.ModelAdmin[Any], request: HttpRequest, queryset: QuerySet[Any]
) -> TemplateResponse | None:
    """
    End the sessions of every user, after a confirmation page.

    The selection is ignored. Superusers only; your own session is kept.
    """
    if not request.user.is_superuser:
        modeladmin.message_user(
            request, _("Only superusers can log out all users."), messages.ERROR
        )
        return None

    if request.POST.get("post") == "yes":
        ended = logout_all_users(keep_session_key=_current_session_key(request))
        modeladmin.message_user(
            request,
            ngettext(
                "Logged out all users, %(count)d session ended.",
                "Logged out all users, %(count)d sessions ended.",
                ended,
            )
            % {"count": ended},
            messages.SUCCESS,
        )
        return None

    opts = modeladmin.model._meta
    context = {
        **modeladmin.admin_site.each_context(request),
        "title": _("Log out all users?"),
        "opts": opts,
        "queryset": queryset,
        "action_checkbox_name": helpers.ACTION_CHECKBOX_NAME,
        "action_name": request.POST.get("action", "logout_all_users_action"),
        "select_across": request.POST.get("select_across", "0"),
        "media": modeladmin.media,
    }
    return TemplateResponse(request, CONFIRM_TEMPLATE, context)
