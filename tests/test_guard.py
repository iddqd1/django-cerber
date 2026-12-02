from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.contrib.auth import authenticate, get_user_model, login
from django.contrib.sessions.models import Session
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import Client
from django.urls import path
from django.utils import timezone

from django_cerber import guard
from django_cerber.guard import suspicious_login
from django_cerber.models import ImpossibleTravelException, LoginEvent

CF_IP = "173.245.48.10"  # inside a Cloudflare range


def login_view(request):
    user = authenticate(
        request, username=request.POST["username"], password=request.POST["password"]
    )
    if user is None:
        return HttpResponse("bad credentials", status=401)
    login(request, user)
    return HttpResponse("ok")


def me_view(request):
    return HttpResponse(
        request.user.username if request.user.is_authenticated else "anon"
    )


urlpatterns = [path("login/", login_view), path("me/", me_view)]


@pytest.fixture(autouse=True)
def _urls(settings):
    settings.ROOT_URLCONF = __name__
    settings.LOGIN_URL = "/login/"


@pytest.fixture
def user(db):
    return get_user_model().objects.create_user("tomasz", password="pw")  # noqa: S106


def do_login(country, client=None, remote_addr=CF_IP, **extra):
    client = client or Client()
    resp = client.post(
        "/login/",
        {"username": "tomasz", "password": "pw"},
        HTTP_CF_IPCOUNTRY=country,
        REMOTE_ADDR=remote_addr,
        **extra,
    )
    return client, resp


def age_last_login(user, **delta):
    ev = LoginEvent.objects.filter(user=user).latest("created")
    ev.created -= timedelta(**delta)
    ev.save(update_fields=["created"])


def test_event_is_timestamped(user):
    do_login("PL")
    ev = LoginEvent.objects.get()
    assert ev.created is not None
    assert ev.modified is not None
    assert ev.country == "PL"
    assert ev.ip == CF_IP


def test_sg_then_pl_five_minutes_later_is_blocked_and_sg_logged_out(user):
    sg, resp = do_login("SG")
    assert resp.status_code == 200
    assert sg.get("/me/").content == b"tomasz"
    age_last_login(user, minutes=5)

    pl, resp = do_login("PL")
    assert resp.status_code == 302
    assert "reason=impossible_travel" in resp["Location"]
    assert pl.get("/me/").content == b"anon"
    assert sg.get("/me/").content == b"anon"  # SG session killed too
    assert Session.objects.count() == 0
    assert LoginEvent.objects.get(country="PL").blocked


def test_change_after_window_is_allowed(user):
    do_login("SG")
    age_last_login(user, hours=2)
    pl, resp = do_login("PL")
    assert resp.status_code == 200
    assert pl.get("/me/").content == b"tomasz"


def test_window_is_configurable(user, settings):
    settings.CERBER_WINDOW = timedelta(minutes=1)
    do_login("SG")
    age_last_login(user, minutes=5)
    _, resp = do_login("PL")
    assert resp.status_code == 200


def test_same_country_is_allowed(user):
    do_login("PL")
    _, resp = do_login("PL")
    assert resp.status_code == 200


def test_legit_user_can_log_back_in_from_original_country(user):
    do_login("SG")
    age_last_login(user, minutes=5)
    do_login("PL")  # blocked
    _, resp = do_login("SG")  # compared with last *allowed* login (SG)
    assert resp.status_code == 200


def test_spoofed_header_not_from_cloudflare_is_ignored(user):
    do_login("SG")
    age_last_login(user, minutes=5)
    _, resp = do_login("PL", remote_addr="8.8.8.8")
    assert resp.status_code == 200
    assert LoginEvent.objects.latest("created").country == ""


def test_unknown_country_is_not_compared(user):
    do_login("SG")
    _, resp = do_login("XX")
    assert resp.status_code == 200


def test_json_clients_get_403(user):
    do_login("SG")
    _, resp = do_login("PL", HTTP_ACCEPT="application/json")
    assert resp.status_code == 403
    assert resp.json()["code"] == "impossible_travel"


def test_tor_allowed_by_default(user):
    _, resp = do_login("T1")
    assert resp.status_code == 200


def test_tor_blocked_when_enabled(user, settings):
    settings.CERBER_BLOCK_TOR = True
    _, resp = do_login("T1")
    assert resp.status_code == 302
    assert "reason=tor" in resp["Location"]


def test_custom_redirect_url(user, settings):
    settings.CERBER_BLOCK_TOR = True
    settings.CERBER_REDIRECT_URL = "/blocked/"
    _, resp = do_login("T1")
    assert resp["Location"] == "/blocked/?reason=tor"


def test_other_sessions_kept_when_logout_all_disabled(user, settings):
    settings.CERBER_LOGOUT_ALL_SESSIONS = False
    sg, _ = do_login("SG")
    do_login("PL")
    assert sg.get("/me/").content == b"tomasz"


def test_disabled_does_nothing(user, settings):
    settings.CERBER_ENABLED = False
    do_login("SG")
    _, resp = do_login("PL")
    assert resp.status_code == 200
    assert not LoginEvent.objects.exists()


def test_suspicious_login_signal(user):
    received = []

    def handler(sender, **kwargs):
        received.append(kwargs)

    suspicious_login.connect(handler)
    try:
        do_login("SG")
        do_login("PL")
    finally:
        suspicious_login.disconnect(handler)

    assert len(received) == 1
    assert received[0]["previous"].country == "SG"
    assert received[0]["current"].country == "PL"


class FakeGeoIPReader:
    """Stands in for geoip2.database.Reader; maps IP -> ISO code."""

    def __init__(self, table):
        self.table = table
        self.queries = []

    def country(self, ip):
        from geoip2.errors import AddressNotFoundError

        self.queries.append(ip)
        if ip not in self.table:
            raise AddressNotFoundError(f"{ip} not found")
        return SimpleNamespace(country=SimpleNamespace(iso_code=self.table[ip]))


@pytest.fixture
def geoip(settings, monkeypatch):
    settings.CERBER_COUNTRY_SOURCES = ("geoip",)
    settings.CERBER_GEOIP_DATABASE = "/data/GeoLite2-Country.mmdb"
    reader = FakeGeoIPReader({"81.2.69.1": "GB", "89.160.20.1": "SE"})
    monkeypatch.setattr(guard, "_geoip_reader", lambda path: reader)
    return reader


def test_geoip_impossible_travel_is_blocked(user, geoip):
    do_login("", remote_addr="81.2.69.1")
    _, resp = do_login("", remote_addr="89.160.20.1")
    assert resp.status_code == 302
    assert "reason=impossible_travel" in resp["Location"]
    assert list(LoginEvent.objects.values_list("country", flat=True)) == [
        "SE",
        "GB",
    ]


def test_geoip_ignores_cf_header(user, geoip):
    do_login("PL", remote_addr="81.2.69.1")
    assert LoginEvent.objects.get().country == "GB"


def test_geoip_unknown_address_is_not_compared(user, geoip):
    do_login("", remote_addr="81.2.69.1")
    _, resp = do_login("", remote_addr="10.0.0.1")
    assert resp.status_code == 200
    assert LoginEvent.objects.latest("created").country == ""


def test_geoip_as_fallback_after_cloudflare(user, geoip, settings):
    settings.CERBER_COUNTRY_SOURCES = ("cloudflare", "geoip")
    do_login("SG")  # via Cloudflare -> header wins, no lookup needed
    assert geoip.queries == []
    _, resp = do_login("", remote_addr="81.2.69.1")  # direct hit -> GeoIP
    assert resp.status_code == 302
    assert geoip.queries == ["81.2.69.1"]


def test_geoip_uses_cf_connecting_ip_behind_cloudflare(user, geoip, settings):
    settings.CERBER_COUNTRY_SOURCES = ("cloudflare", "geoip")
    do_login("", HTTP_CF_CONNECTING_IP="89.160.20.1")
    assert geoip.queries == ["89.160.20.1"]
    assert LoginEvent.objects.get().country == "SE"


def test_geoip_only_does_not_trust_cf_connecting_ip(user, geoip):
    do_login("", remote_addr="81.2.69.1", HTTP_CF_CONNECTING_IP="89.160.20.1")
    assert geoip.queries == ["81.2.69.1"]


def test_geoip_without_database_setting_is_improperly_configured(user, settings):
    settings.CERBER_COUNTRY_SOURCES = ("geoip",)
    with pytest.raises(ImproperlyConfigured, match="CERBER_GEOIP_DATABASE"):
        do_login("")


def test_unknown_country_source_is_improperly_configured(user, settings):
    settings.CERBER_COUNTRY_SOURCES = ("ipinfo",)
    with pytest.raises(ImproperlyConfigured, match="ipinfo"):
        do_login("")


PROXY_IP = "10.0.0.2"  # e.g. nginx / load balancer in front of the app


def test_proxy_header_used_for_geoip(user, geoip, settings):
    settings.CERBER_PROXY_IP_HEADER = "X-Forwarded-For"
    do_login("", remote_addr=PROXY_IP, HTTP_X_FORWARDED_FOR="81.2.69.1")
    assert geoip.queries == ["81.2.69.1"]
    ev = LoginEvent.objects.get()
    assert (ev.country, ev.ip) == ("GB", "81.2.69.1")


def test_proxy_header_ignores_client_supplied_entries(user, geoip, settings):
    settings.CERBER_PROXY_IP_HEADER = "X-Forwarded-For"
    # client forged "89.160.20.1", our proxy appended the real address
    do_login("", remote_addr=PROXY_IP, HTTP_X_FORWARDED_FOR="89.160.20.1, 81.2.69.1")
    assert geoip.queries == ["81.2.69.1"]


def test_proxy_count_picks_entry_from_the_right(user, geoip, settings):
    settings.CERBER_PROXY_IP_HEADER = "X-Forwarded-For"
    settings.CERBER_PROXY_COUNT = 2
    do_login(
        "",
        remote_addr=PROXY_IP,
        HTTP_X_FORWARDED_FOR="1.1.1.1, 89.160.20.1, 10.0.0.1",
    )
    assert geoip.queries == ["89.160.20.1"]


def test_proxy_header_missing_or_invalid_falls_back_to_remote_addr(
    user, geoip, settings
):
    settings.CERBER_PROXY_IP_HEADER = "X-Real-IP"
    do_login("", remote_addr="81.2.69.1")
    do_login("", remote_addr="81.2.69.1", HTTP_X_REAL_IP="not-an-ip")
    assert geoip.queries == ["81.2.69.1", "81.2.69.1"]


def test_cloudflare_behind_own_proxy(user, settings):
    # Cloudflare -> nginx -> app: REMOTE_ADDR is nginx, nginx reports CF's IP.
    settings.CERBER_PROXY_IP_HEADER = "X-Forwarded-For"
    do_login(
        "PL",
        remote_addr=PROXY_IP,
        HTTP_X_FORWARDED_FOR=CF_IP,
        HTTP_CF_CONNECTING_IP="81.2.69.1",
    )
    ev = LoginEvent.objects.get()
    assert (ev.country, ev.ip) == ("PL", "81.2.69.1")


def test_cloudflare_header_rejected_when_proxy_reports_non_cf_peer(user, settings):
    settings.CERBER_PROXY_IP_HEADER = "X-Forwarded-For"
    do_login("PL", remote_addr=CF_IP, HTTP_X_FORWARDED_FOR="8.8.8.8")
    assert LoginEvent.objects.get().country == ""


def test_invalid_proxy_count_is_improperly_configured(user, settings):
    settings.CERBER_PROXY_IP_HEADER = "X-Forwarded-For"
    settings.CERBER_PROXY_COUNT = 0
    with pytest.raises(ImproperlyConfigured, match="CERBER_PROXY_COUNT"):
        do_login("", HTTP_X_FORWARDED_FOR="81.2.69.1")


def add_exception(user, country, **kwargs):
    return ImpossibleTravelException.objects.create(
        user=user, country=country, **kwargs
    )


def test_exception_allows_jump_to_exempted_country(user):
    add_exception(user, "sg", note="Zscaler SG egress")
    pl, _ = do_login("PL")
    sg, resp = do_login("SG")
    assert resp.status_code == 200
    assert sg.get("/me/").content == b"tomasz"
    assert pl.get("/me/").content == b"tomasz"  # other session untouched
    ev = LoginEvent.objects.latest("created")
    assert not ev.blocked
    assert ev.reason == "impossible_travel_exempted"


def test_exception_allows_jump_back_from_exempted_country(user):
    add_exception(user, "SG")
    do_login("PL")
    do_login("SG")
    _, resp = do_login("PL")
    assert resp.status_code == 200


def test_exception_does_not_cover_other_countries(user):
    add_exception(user, "SG")
    do_login("PL")
    _, resp = do_login("DE")
    assert resp.status_code == 302


def test_exception_is_per_user(user):
    other = get_user_model().objects.create_user("other", password="pw")  # noqa: S106
    add_exception(other, "SG")
    do_login("PL")
    _, resp = do_login("SG")
    assert resp.status_code == 302


def test_expired_exception_is_ignored(user):
    add_exception(user, "SG", valid_until=timezone.now() - timedelta(minutes=1))
    do_login("PL")
    _, resp = do_login("SG")
    assert resp.status_code == 302


def test_exception_valid_until_in_future_applies(user):
    add_exception(user, "SG", valid_until=timezone.now() + timedelta(days=7))
    do_login("PL")
    _, resp = do_login("SG")
    assert resp.status_code == 200


def test_exception_country_is_upper_cased(user):
    assert add_exception(user, " sg ").country == "SG"


def test_blocked_country_is_always_blocked(user, settings):
    settings.CERBER_BLOCKED_COUNTRIES = ("ru",)
    client, resp = do_login("RU")  # first login ever, no travel involved
    assert resp.status_code == 302
    assert "reason=blocked_country" in resp["Location"]
    assert client.get("/me/").content == b"anon"
    ev = LoginEvent.objects.get()
    assert (ev.blocked, ev.reason) == (True, "blocked_country")


def test_blocked_country_overrides_travel_exception(user, settings):
    settings.CERBER_BLOCKED_COUNTRIES = ("RU",)
    add_exception(user, "RU")
    do_login("RU")
    assert LoginEvent.objects.get().reason == "blocked_country"


def test_blocked_country_ends_other_sessions(user, settings):
    settings.CERBER_BLOCKED_COUNTRIES = ("RU",)
    pl, _ = do_login("PL")
    do_login("RU")
    assert pl.get("/me/").content == b"anon"


def test_blocked_country_via_geoip(user, geoip, settings):
    settings.CERBER_BLOCKED_COUNTRIES = ("SE",)
    _, resp = do_login("", remote_addr="89.160.20.1")
    assert resp.status_code == 302


def test_blocked_country_json_message(user, settings):
    settings.CERBER_BLOCKED_COUNTRIES = ("RU",)
    _, resp = do_login("RU", HTTP_ACCEPT="application/json")
    assert resp.status_code == 403
    assert resp.json()["code"] == "blocked_country"
    assert "country" in resp.json()["detail"]


def test_blocked_country_ignored_when_header_not_from_cloudflare(user, settings):
    settings.CERBER_BLOCKED_COUNTRIES = ("RU",)
    _, resp = do_login("RU", remote_addr="8.8.8.8")
    assert resp.status_code == 200
