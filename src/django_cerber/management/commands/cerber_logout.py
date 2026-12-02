from __future__ import annotations

from typing import Any

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError, CommandParser

from django_cerber.sessions import logout_all_users, logout_users


class Command(BaseCommand):
    """``manage.py cerber_logout --user alice --user 42`` or ``--all``."""

    help = "End the sessions of selected users, or of all users."

    def add_arguments(self, parser: CommandParser) -> None:
        """Either --user (repeatable) or --all."""
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument(
            "--user",
            action="append",
            dest="users",
            metavar="USERNAME_OR_PK",
            help="User to log out, by username or primary key. Repeatable.",
        )
        group.add_argument("--all", action="store_true", help="Log out every user.")

    def handle(self, *args: Any, **options: Any) -> None:
        """Run the logout."""
        if options["all"]:
            ended = logout_all_users()
            self.stdout.write(self.style.SUCCESS(f"Ended {ended} session(s)."))
            return
        user_ids = [self._resolve(value) for value in options["users"]]
        ended = logout_users(user_ids)
        self.stdout.write(
            self.style.SUCCESS(
                f"Logged out {len(user_ids)} user(s), ended {ended} session(s)."
            )
        )

    def _resolve(self, value: str) -> Any:
        user_model = get_user_model()
        try:
            return user_model._default_manager.get_by_natural_key(value).pk
        except user_model.DoesNotExist:
            pass
        try:
            return user_model._default_manager.get(pk=value).pk
        except (user_model.DoesNotExist, ValueError, TypeError):
            raise CommandError(f"User {value!r} not found.") from None
