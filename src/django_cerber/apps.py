from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _


class CerberAppConfig(AppConfig):
    """App config for Django Cerber."""

    name = "django_cerber"
    verbose_name = _("cerber")
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        """Register the ``user_logged_in`` receiver."""
        from . import guard  # noqa: F401
