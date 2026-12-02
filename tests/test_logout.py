import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.sessions.models import Session
from django.core.management import CommandError, call_command
from django.test import Client
from django.urls import reverse

from django_cerber.models import ImpossibleTravelException, LoginEvent
from django_cerber.sessions import logout_all_users, logout_user, logout_users

User = get_user_model()
CHANGELIST = "admin:django_cerber_loginevent_changelist"


def make_user(username):
    return User.objects.create_user(username, password="pw")  # noqa: S106


def logged_in(user):
    """A client with a live session for ``user`` (recorded by Cerber)."""
    client = Client()
    client.force_login(user)
    return client


def is_logged_in(client):
    return Session.objects.filter(session_key=client.session.session_key).exists()


@pytest.fixture
def alice(db):
    return make_user("alice")


@pytest.fixture
def bob(db):
    return make_user("bob")


def test_logout_user_ends_all_their_sessions(alice, bob):
    a1, a2, b = logged_in(alice), logged_in(alice), logged_in(bob)
    assert logout_user(alice) == 2
    assert not is_logged_in(a1)
    assert not is_logged_in(a2)
    assert is_logged_in(b)


def test_logout_users_counts_only_live_sessions(alice):
    client = logged_in(alice)
    client.logout()  # session already gone
    assert logout_users([alice.pk]) == 0


def test_logout_all_users_keeps_given_session(alice, bob):
    a, b = logged_in(alice), logged_in(bob)
    assert logout_all_users(keep_session_key=a.session.session_key) == 1
    assert is_logged_in(a)
    assert not is_logged_in(b)


def test_logout_all_users(alice, bob):
    a, b = logged_in(alice), logged_in(bob)
    assert logout_all_users() == 2
    assert not is_logged_in(a)
    assert not is_logged_in(b)


# --- admin actions ----------------------------------------------------------


def run_action(client, action, ids, url=CHANGELIST, **extra):
    return client.post(
        reverse(url),
        {"action": action, "_selected_action": [str(i) for i in ids], **extra},
        follow=True,
    )


def test_admin_logout_selected_users(admin_client, alice, bob):
    a, b = logged_in(alice), logged_in(bob)
    event = LoginEvent.objects.filter(user=alice).earliest("created")
    resp = run_action(admin_client, "logout_selected_users", [event.pk])
    assert resp.status_code == 200
    assert "Logged out 1 user(s), 1 session ended." in resp.content.decode()
    assert not is_logged_in(a)
    assert is_logged_in(b)
    assert is_logged_in(admin_client)


def test_admin_logout_selected_users_from_exceptions(admin_client, alice):
    a = logged_in(alice)
    exc = ImpossibleTravelException.objects.create(user=alice, country="SG")
    run_action(
        admin_client,
        "logout_selected_users",
        [exc.pk],
        url="admin:django_cerber_impossibletravelexception_changelist",
    )
    assert not is_logged_in(a)


def test_admin_logout_all_asks_for_confirmation_first(admin_client, alice):
    a = logged_in(alice)
    event = LoginEvent.objects.earliest("created")
    resp = run_action(admin_client, "logout_all_users_action", [event.pk])
    assert "Log out all users?" in resp.content.decode()
    assert resp.templates[0].name == "admin/django_cerber/logout_all_confirmation.html"
    assert is_logged_in(a)


def test_admin_logout_all_after_confirmation(admin_client, alice, bob):
    a, b = logged_in(alice), logged_in(bob)
    event = LoginEvent.objects.earliest("created")
    resp = run_action(admin_client, "logout_all_users_action", [event.pk], post="yes")
    assert "Logged out all users, 2 sessions ended." in resp.content.decode()
    assert not is_logged_in(a)
    assert not is_logged_in(b)
    assert is_logged_in(admin_client)  # own session kept


def test_admin_logout_all_requires_superuser(alice):
    staff = make_user("staff")
    staff.is_staff = True
    staff.save()
    staff.user_permissions.add(
        *Permission.objects.filter(
            codename__in=["view_loginevent", "change_loginevent"]
        )
    )
    a = logged_in(alice)
    resp = run_action(
        logged_in(staff),
        "logout_all_users_action",
        [LoginEvent.objects.earliest("created").pk],
        post="yes",
    )
    assert "Only superusers can log out all users." in resp.content.decode()
    assert is_logged_in(a)


# --- management command ------------------------------------------------------


def test_command_logout_by_username_and_pk(alice, bob):
    carol = make_user("carol")
    a, b, c = logged_in(alice), logged_in(bob), logged_in(carol)
    call_command("cerber_logout", "--user", "alice", "--user", str(bob.pk))
    assert not is_logged_in(a)
    assert not is_logged_in(b)
    assert is_logged_in(c)


def test_command_logout_all(alice, bob):
    a, b = logged_in(alice), logged_in(bob)
    call_command("cerber_logout", "--all")
    assert not is_logged_in(a)
    assert not is_logged_in(b)


def test_command_unknown_user(db):
    with pytest.raises(CommandError, match="nobody"):
        call_command("cerber_logout", "--user", "nobody")


def test_command_requires_user_or_all(db):
    with pytest.raises(CommandError):
        call_command("cerber_logout")
