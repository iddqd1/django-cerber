from __future__ import annotations

from collections.abc import Callable

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect

from .conf import app_settings

MESSAGES = {
    "impossible_travel": "Login blocked: unusual location change.",
    "blocked_country": "Login blocked: logins from this country are not allowed.",
    "tor": "Login blocked: logins via Tor are not allowed.",
    "": "Login blocked.",
}


def _wants_json(request: HttpRequest) -> bool:
    return (
        "application/json" in request.headers.get("Accept", "")
        or request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or request.path.startswith("/api/")
    )


class CerberMiddleware:
    """
    Replace the login view's success response when the login was blocked.

    Put it after ``SessionMiddleware`` and ``AuthenticationMiddleware``.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Swap the response for a 403 / redirect if the login was blocked."""
        response = self.get_response(request)
        reason = getattr(request, "cerber_blocked", None)
        if not reason:
            return response
        if _wants_json(request):
            return JsonResponse(
                {"detail": MESSAGES.get(reason, MESSAGES[""]), "code": reason},
                status=403,
            )
        url = app_settings.CERBER_REDIRECT_URL or settings.LOGIN_URL
        return redirect(f"{url}?reason={reason}")
