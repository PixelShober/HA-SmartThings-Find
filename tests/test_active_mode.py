"""Tests for the active-mode gating in get_device_location/_web_request_location_update.

CONF_ACTIVE_MODE_SMARTTAGS used to be offered in the options flow and stored
in hass.data, but nothing ever read it back - flipping it had zero effect.
These tests pin down the fix: the flag must gate a best-effort "request a
fresh fix" call, and that call must stay a silent no-op whenever the web
session (or the device's web id) isn't available, so passive reads are
never disrupted.
"""
import asyncio
from unittest import mock

from custom_components.smartthings_find import utils
from custom_components.smartthings_find.const import DOMAIN, CONF_ACTIVE_MODE_SMARTTAGS

ENTRY_ID = "entry1"


class FakeHass:
    def __init__(self, active_mode: bool):
        self.data = {DOMAIN: {ENTRY_ID: {CONF_ACTIVE_MODE_SMARTTAGS: active_mode}}}


class FakeResponse:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    def __init__(self):
        self.post_calls = []

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        return FakeResponse()


def make_dev_data():
    return {
        "device_id": "dev1",
        "name": "My Tag",
        "is_tracker": True,
        "st_device_id": "st-dev1",
    }


def patch_geolocation_read(monkeypatch):
    async def fake_execute(*args, **kwargs):
        return 200, {"statusCode": 200, "message": {"items": []}}
    monkeypatch.setattr(utils, "_execute_installed_app", fake_execute)


def test_active_mode_on_requests_fresh_fix(monkeypatch):
    patch_geolocation_read(monkeypatch)
    spy = mock.AsyncMock()
    monkeypatch.setattr(utils, "_web_request_location_update", spy)

    asyncio.run(utils.get_device_location(
        FakeHass(active_mode=True), session=None, dev_data=make_dev_data(), entry_id=ENTRY_ID
    ))

    spy.assert_awaited_once()


def test_active_mode_off_skips_fresh_fix(monkeypatch):
    patch_geolocation_read(monkeypatch)
    spy = mock.AsyncMock()
    monkeypatch.setattr(utils, "_web_request_location_update", spy)

    asyncio.run(utils.get_device_location(
        FakeHass(active_mode=False), session=None, dev_data=make_dev_data(), entry_id=ENTRY_ID
    ))

    spy.assert_not_awaited()


def test_request_update_is_noop_without_web_session(monkeypatch):
    monkeypatch.setattr(utils, "_web_ensure_session", mock.AsyncMock(return_value=False))
    session = FakeSession()

    asyncio.run(utils._web_request_location_update(
        FakeHass(active_mode=True), session, ENTRY_ID, make_dev_data()
    ))

    assert session.post_calls == []


def test_request_update_is_noop_without_resolvable_device_id(monkeypatch):
    monkeypatch.setattr(utils, "_web_ensure_session", mock.AsyncMock(return_value=True))
    monkeypatch.setattr(utils, "_web_dvce_id", mock.AsyncMock(return_value=(None, "no_web_device_for_x")))
    session = FakeSession()

    asyncio.run(utils._web_request_location_update(
        FakeHass(active_mode=True), session, ENTRY_ID, make_dev_data()
    ))

    assert session.post_calls == []


def test_request_update_posts_check_connection_with_location(monkeypatch):
    monkeypatch.setattr(utils, "_web_ensure_session", mock.AsyncMock(return_value=True))
    monkeypatch.setattr(utils, "_web_dvce_id", mock.AsyncMock(return_value=("dvce-1", None)))
    session = FakeSession()
    hass = FakeHass(active_mode=True)
    hass.data[DOMAIN][ENTRY_ID]["web_csrf"] = "csrf-token"

    asyncio.run(utils._web_request_location_update(hass, session, ENTRY_ID, make_dev_data()))

    assert len(session.post_calls) == 1
    url, kwargs = session.post_calls[0]
    assert url.endswith("/dm/addOperation.do")
    assert kwargs["json"]["operation"] == "CHECK_CONNECTION_WITH_LOCATION"
    assert kwargs["json"]["dvceId"] == "dvce-1"
