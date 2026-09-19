"""Unit tests for app.engine.scanners.udp_transport.

All tests use a fake socket -- no real sockets or network access.
"""

from __future__ import annotations

import socket

import pytest

from app.engine.scanners.udp_transport import (
    STATE_CLOSED,
    STATE_OPEN,
    STATE_OPEN_FILTERED,
    send_udp_probe,
)


class FakeSocket:
    """A minimal stand-in for socket.socket, fully scripted for tests."""

    def __init__(
        self,
        family,
        type_,
        *,
        recv_return: bytes | None = None,
        recv_raises: Exception | None = None,
        sendto_raises: Exception | None = None,
    ):
        self.family = family
        self.type = type_
        self._recv_return = recv_return
        self._recv_raises = recv_raises
        self._sendto_raises = sendto_raises

        self.timeout_set = None
        self.sent_payload = None
        self.sent_destination = None
        self.close_calls = 0

    def settimeout(self, timeout):
        self.timeout_set = timeout

    def sendto(self, payload, destination):
        self.sent_payload = payload
        self.sent_destination = destination
        if self._sendto_raises is not None:
            raise self._sendto_raises

    def recv(self, bufsize):
        if self._recv_raises is not None:
            raise self._recv_raises
        return self._recv_return if self._recv_return is not None else b""

    def close(self):
        self.close_calls += 1


def make_factory(**fake_socket_kwargs):
    """Build a socket_factory that records the single FakeSocket it creates."""
    created: list[FakeSocket] = []

    def factory(family, type_):
        sock = FakeSocket(family, type_, **fake_socket_kwargs)
        created.append(sock)
        return sock

    factory.created = created
    return factory


def test_ipv4_uses_af_inet_and_plain_destination_tuple():
    factory = make_factory(recv_return=b"pong")
    result = send_udp_probe("192.0.2.10", 53, b"ping", 1.0, socket_factory=factory)

    assert result == STATE_OPEN
    sock = factory.created[0]
    assert sock.family == socket.AF_INET
    assert sock.type == socket.SOCK_DGRAM
    assert sock.sent_destination == ("192.0.2.10", 53)


def test_ipv6_uses_af_inet6_and_four_tuple_destination():
    factory = make_factory(recv_return=b"pong")
    result = send_udp_probe("2001:db8::1", 53, b"ping", 1.0, socket_factory=factory)

    assert result == STATE_OPEN
    sock = factory.created[0]
    assert sock.family == socket.AF_INET6
    assert sock.type == socket.SOCK_DGRAM
    assert sock.sent_destination == ("2001:db8::1", 53, 0, 0)


def test_response_received_reports_open():
    factory = make_factory(recv_return=b"some udp response")
    result = send_udp_probe("192.0.2.10", 123, b"ping", 1.0, socket_factory=factory)
    assert result == STATE_OPEN


def test_recv_timeout_reports_open_filtered_not_open():
    factory = make_factory(recv_raises=socket.timeout())
    result = send_udp_probe("192.0.2.10", 33434, b"", 0.5, socket_factory=factory)
    assert result == STATE_OPEN_FILTERED


def test_connection_refused_on_recv_reports_closed():
    factory = make_factory(recv_raises=ConnectionRefusedError())
    result = send_udp_probe("192.0.2.10", 9999, b"", 0.5, socket_factory=factory)
    assert result == STATE_CLOSED


def test_connection_refused_on_send_reports_closed():
    factory = make_factory(sendto_raises=ConnectionRefusedError())
    result = send_udp_probe("192.0.2.10", 9999, b"", 0.5, socket_factory=factory)
    assert result == STATE_CLOSED


def test_ambiguous_oserror_on_recv_reports_open_filtered_not_closed():
    factory = make_factory(recv_raises=OSError("some ambiguous network error"))
    result = send_udp_probe("192.0.2.10", 161, b"", 0.5, socket_factory=factory)
    assert result == STATE_OPEN_FILTERED


def test_invalid_literal_is_rejected_without_touching_socket_factory():
    calls = []

    def factory(family, type_):
        calls.append((family, type_))
        raise AssertionError("socket_factory must not be called for an invalid literal")

    with pytest.raises(ValueError):
        send_udp_probe("not-a-valid-ip-or-hostname", 53, b"", 1.0, socket_factory=factory)

    assert calls == []


def test_hostname_is_rejected_not_resolved():
    def factory(family, type_):
        raise AssertionError("socket_factory must not be called for a hostname")

    with pytest.raises(ValueError):
        send_udp_probe("example.com", 53, b"", 1.0, socket_factory=factory)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"recv_return": b"pong"},
        {"recv_raises": socket.timeout()},
        {"recv_raises": ConnectionRefusedError()},
        {"recv_raises": OSError("ambiguous")},
        {"sendto_raises": ConnectionRefusedError()},
    ],
)
def test_socket_is_always_closed(kwargs):
    factory = make_factory(**kwargs)
    send_udp_probe("192.0.2.10", 53, b"ping", 1.0, socket_factory=factory)
    assert factory.created[0].close_calls == 1


def test_socket_closed_even_when_send_raises_unexpected_oserror():
    factory = make_factory(sendto_raises=OSError("unreachable, ambiguous"))
    result = send_udp_probe("192.0.2.10", 53, b"ping", 1.0, socket_factory=factory)
    assert result == STATE_OPEN_FILTERED
    assert factory.created[0].close_calls == 1
