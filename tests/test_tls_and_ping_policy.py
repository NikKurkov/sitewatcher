import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sitewatcher.checks import ping, tls_cert
from sitewatcher.checks.base import Status


NOW = datetime(2026, 10, 21, 12, tzinfo=timezone.utc)

# Locale-independent OpenSSL notAfter rendering; strftime('%b') would localize the month.
ENGLISH_MONTH = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')


def openssl_not_after(moment):
    return f'{ENGLISH_MONTH[moment.month - 1]} {moment.day:2d} {moment:%H:%M:%S} {moment.year} GMT'


class FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)


@pytest.mark.parametrize(('days', 'sans', 'expected'), [
    (-1, ['example.test'], Status.CRIT),
    (0, ['example.test'], Status.CRIT),
    (3, ['example.test'], Status.CRIT),
    (4, ['example.test'], Status.WARN),
    (30, ['example.test'], Status.WARN),
    (31, ['example.test'], Status.OK),
    (31, ['other.test'], Status.WARN),
    (31, [], Status.WARN),
    (-1, [], Status.CRIT),
])
def test_tls_expiry_and_identity_policy(monkeypatch, days, sans, expected):
    monkeypatch.setattr(tls_cert, 'datetime', FixedDatetime)
    expiration = NOW + timedelta(days=days)
    cert = {
        'notAfter': openssl_not_after(expiration),
        'subjectAltName': [('DNS', name) for name in sans],
    }
    check = tls_cert.TlsCertCheck('example.test')
    monkeypatch.setattr(check, '_fetch_peer_cert', AsyncMock(return_value=tls_cert._TlsResult(
        cert=cert, fetched_at=NOW,
    )))
    result = asyncio.run(check.run())
    assert result.status is expected
    assert result.metrics['days_left'] == days
    assert result.metrics['host_matches'] is ('example.test' in sans)
    assert result.metrics['san_present'] is bool(sans)


@pytest.mark.parametrize('expiration', [None, 'not a date'])
def test_tls_missing_or_invalid_expiry_is_unknown(monkeypatch, expiration):
    check = tls_cert.TlsCertCheck('example.test')
    monkeypatch.setattr(check, '_fetch_peer_cert', AsyncMock(return_value=tls_cert._TlsResult(
        cert={'notAfter': expiration, 'subjectAltName': [('DNS', 'example.test')]}, fetched_at=NOW,
    )))
    assert asyncio.run(check.run()).status is Status.UNKNOWN


@pytest.mark.parametrize(('raw', 'expected'), [
    ('Jun 10 12:00:00 2025 GMT', datetime(2025, 6, 10, 12, tzinfo=timezone.utc)),
    ('jul  9 08:09:10 2027 gmt', datetime(2027, 7, 9, 8, 9, 10, tzinfo=timezone.utc)),
    ('Jun 10 12:00:00 2025 UTC', datetime(2025, 6, 10, 12, tzinfo=timezone.utc)),
])
def test_tls_not_after_parses_fixed_english_dates(raw, expected):
    assert tls_cert._parse_not_after({'notAfter': raw}) == expected


@pytest.mark.parametrize('raw', [
    'Jun 32 12:00:00 2025 GMT', 'Jun 10 25:61:00 2025 GMT', 'Red 10 12:00:00 2025 GMT',
    'Jun 10 12:00:00 2025 MSK', 'Jun 10 12:00:00 2025', 'not a date', '',
])
def test_tls_not_after_rejects_malformed_dates(raw):
    assert tls_cert._parse_not_after({'notAfter': raw}) is None


def test_tls_not_after_parsing_is_locale_independent(monkeypatch):
    """A non-English LC_TIME host must not break OpenSSL notAfter parsing.

    datetime.strptime builds %b month names from calendar.month_abbr, which the C
    library localizes. Rebuild the strptime cache with Russian abbreviations to
    reproduce such a host and keep the fixed OpenSSL format readable.
    """
    import _strptime

    russian = ['', 'янв', 'фев', 'мар', 'апр', 'май', 'июн',
               'июл', 'авг', 'сен', 'окт', 'ноя', 'дек']

    class localized_calendar:
        def __init__(self, module):
            self._module = module

        def __getattr__(self, name):
            return getattr(self._module, name)

        @property
        def month_abbr(self):
            return russian

    monkeypatch.setattr(_strptime, 'calendar', localized_calendar(_strptime.calendar))
    monkeypatch.setattr(_strptime, '_TimeRE_cache', _strptime.TimeRE())
    monkeypatch.setattr(_strptime, '_regex_cache', {})
    assert tls_cert._parse_not_after({'notAfter': 'Jun 10 12:00:00 2025 GMT'}) == datetime(
        2025, 6, 10, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize('expiration', ['2026-11-21T12:00:00', '2026-11-21T15:00:00+03:00'])
def test_tls_iso_expiry_is_normalized_to_utc(monkeypatch, expiration):
    monkeypatch.setattr(tls_cert, 'datetime', FixedDatetime)
    check = tls_cert.TlsCertCheck('example.test')
    monkeypatch.setattr(check, '_fetch_peer_cert', AsyncMock(return_value=tls_cert._TlsResult(
        cert={'notAfter': expiration, 'subjectAltName': [('DNS', 'example.test')]}, fetched_at=NOW,
    )))
    result = asyncio.run(check.run())
    assert result.status is Status.OK
    assert result.metrics['days_left'] == 31
    assert result.metrics['expires_at'] == '2026-11-21T12:00:00+00:00'


def test_ping_successful_icmp_skips_tcp(monkeypatch):
    monkeypatch.setattr(ping, 'HAVE_ICMP', True)
    monkeypatch.setattr(ping, 'icmp_async_ping', AsyncMock(return_value=SimpleNamespace(
        is_alive=True, avg_rtt=12.345,
    )))
    check = ping.PingCheck('example.test')
    async def unexpected(**kwargs):
        pytest.fail('a completed ICMP probe must not trigger a TCP fallback')
    monkeypatch.setattr(check, '_tcp_ping', unexpected)
    result = asyncio.run(check.run())
    assert result.status is Status.OK
    assert result.metrics['method'] == 'icmp'
    assert result.metrics['avg_rtt_ms'] == 12.35


@pytest.mark.parametrize(('rtt', 'expected'), [(8, Status.OK), (-1, Status.CRIT)])
def test_ping_tries_tcp_after_no_icmp_reply(monkeypatch, rtt, expected):
    monkeypatch.setattr(ping, 'HAVE_ICMP', True)
    monkeypatch.setattr(ping, 'icmp_async_ping', AsyncMock(return_value=SimpleNamespace(
        is_alive=False,
    )))
    check = ping.PingCheck('example.test')
    fallback = AsyncMock(return_value=rtt)
    monkeypatch.setattr(check, '_tcp_ping', fallback)
    result = asyncio.run(check.run())
    fallback.assert_awaited_once()
    assert result.status is expected
    assert result.metrics['method'] == 'tcp'


@pytest.mark.parametrize('icmp_available', [True, False])
def test_ping_tcp_fallback_connects_and_closes_loopback(monkeypatch, icmp_available):
    monkeypatch.setattr(ping, 'HAVE_ICMP', icmp_available)
    monkeypatch.setattr(ping, 'icmp_async_ping', AsyncMock(side_effect=PermissionError))
    async def scenario():
        disconnected = asyncio.Event()
        async def accepted(reader, writer):
            try:
                assert await reader.read() == b''
                disconnected.set()
            finally:
                writer.close()
                await writer.wait_closed()
        server = await asyncio.start_server(accepted, '127.0.0.1', 0)
        try:
            port = server.sockets[0].getsockname()[1]
            result = await ping.PingCheck('127.0.0.1', tcp_port=port).run()
            await asyncio.wait_for(disconnected.wait(), timeout=5)
            assert result.status is Status.OK
            assert result.metrics['method'] == 'tcp'
            assert result.metrics['port'] == port
            assert result.metrics['rtt_ms'] >= 0
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())


@pytest.mark.parametrize('error', [ConnectionRefusedError, TimeoutError])
def test_ping_failed_tcp_fallback_is_critical(monkeypatch, error):
    monkeypatch.setattr(ping, 'HAVE_ICMP', False)
    monkeypatch.setattr(asyncio, 'open_connection', AsyncMock(side_effect=error))
    result = asyncio.run(ping.PingCheck('example.test').run())
    assert result.status is Status.CRIT
    assert result.metrics['method'] == 'tcp'


def test_ping_icmp_cancellation_does_not_fallback(monkeypatch):
    monkeypatch.setattr(ping, 'HAVE_ICMP', True)
    monkeypatch.setattr(ping, 'icmp_async_ping', AsyncMock(side_effect=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(ping.PingCheck('example.test').run())


def test_ping_tcp_cancellation_closes_writer(monkeypatch):
    monkeypatch.setattr(ping, 'HAVE_ICMP', False)
    closed = []
    writer = SimpleNamespace(
        close=lambda: closed.append(True),
        wait_closed=AsyncMock(side_effect=asyncio.CancelledError),
    )
    monkeypatch.setattr(asyncio, 'open_connection', AsyncMock(return_value=(None, writer)))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(ping.PingCheck('example.test').run())
    assert closed


def test_ping_connect_cancellation_propagates(monkeypatch):
    monkeypatch.setattr(ping, 'HAVE_ICMP', False)
    async def scenario():
        connecting = asyncio.Event()
        async def connect(*args):
            connecting.set()
            await asyncio.Future()
        monkeypatch.setattr(asyncio, 'open_connection', connect)
        task = asyncio.create_task(ping.PingCheck('example.test').run())
        await connecting.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(scenario())
