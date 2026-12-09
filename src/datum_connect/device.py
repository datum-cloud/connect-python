# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Devices: the host side of a tunnel.

A device belongs to the caller. A client never closes it, and stopping a
client leaves it open. Close a device after the clients using it stopped.
"""

from __future__ import annotations

import ctypes as C
import logging
from collections.abc import Callable

from . import _ffi
from .errors import InvalidArgumentError, check

#: The inner MTU the provider assigns.
INNER_MTU = 1280


class Device:
    """A device. Create one with :meth:`tun`, :meth:`from_fd`, or
    :class:`PacketDevice`."""

    _h: _ffi.Handle

    def __init__(self, *_args: object, **_kwargs: object) -> None:
        # Only the library's own handles may be freed, so a caller can't
        # hand one in. Raise before any handle is adopted.
        raise TypeError("create a Device with Device.tun, Device.from_fd or PacketDevice")

    def _adopt(self, handle: int) -> None:
        """Takes ownership of a handle the library just returned."""
        self._h = _ffi.Handle(handle, _ffi.lib().datum_connect_device_free, "device")

    @staticmethod
    def _from_handle(handle: int) -> Device:
        d = Device.__new__(Device)
        d._adopt(handle)
        return d

    @classmethod
    def tun(cls, name: str | None = None, mtu: int = INNER_MTU) -> Device:
        """Creates a TUN interface, named ``name`` or by the system.

        Needs the privileges the platform asks for (``CAP_NET_ADMIN`` on
        Linux, root on macOS); without them it raises
        :class:`~datum_connect.DeviceError`.
        """
        if not 0 <= mtu < 2**16:
            raise InvalidArgumentError(
                "mtu must fit in an unsigned 16-bit integer",
                status=_ffi.DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            )
        b = _ffi.utf8(name or "")
        h = _ffi.handle()
        check(_ffi.lib().datum_connect_device_tun_create(b, len(b), mtu, C.byref(h)))
        assert h.value is not None
        return Device._from_handle(h.value)

    @classmethod
    def from_fd(cls, fd: int) -> Device:
        """Uses a TUN file descriptor an OS VPN framework handed over.

        The library duplicates it, so the caller keeps and closes its own.
        The duplicate is set non-blocking, which also affects the caller's.
        Unix only.
        """
        limit = 1 << (C.sizeof(C.c_int) * 8 - 1)
        if not -limit <= fd < limit:
            raise InvalidArgumentError(
                "fd exceeds the range of a C int", status=_ffi.DATUM_CONNECT_ERR_INVALID_ARGUMENT
            )
        h = _ffi.handle()
        check(_ffi.lib().datum_connect_device_from_fd(fd, C.byref(h)))
        assert h.value is not None
        return Device._from_handle(h.value)

    @property
    def name(self) -> str | None:
        """A TUN device's interface name, ``None`` for other devices."""
        with self._h.use() as p:
            s, name = _ffi.copy_string(_ffi.lib().datum_connect_device_name, p)
        if s == _ffi.DATUM_CONNECT_ERR_NOT_FOUND:
            return None
        check(s)
        return name

    @property
    def closed(self) -> bool:
        return self._h.closed

    def close(self) -> None:
        """Frees the device and closes what the library opened for it."""
        self._h.close()

    def __enter__(self) -> Device:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        # A failed constructor leaves no handle to free.
        h: _ffi.Handle | None = getattr(self, "_h", None)
        if h is None:
            return
        try:
            h.close()
        except Exception:  # pragma: no cover - interpreter shutdown
            pass


PacketHandler = Callable[[bytes], None]


class PacketDevice(Device):
    """A device where the application hands packets in and takes them out.

    ``on_packet`` receives each IPv6 packet from the tunnel, as ``bytes``,
    on a library thread: it must return quickly. :meth:`send` queues packets
    for the tunnel, up to ``queue`` at a time.
    """

    def __init__(self, on_packet: PacketHandler, *, queue: int = 256) -> None:
        if not 1 <= queue < 1 << (C.sizeof(C.c_size_t) * 8):
            raise InvalidArgumentError(
                "queue must be positive and fit in a C size_t",
                status=_ffi.DATUM_CONNECT_ERR_INVALID_ARGUMENT,
            )
        self._on_packet = on_packet
        # The library calls this until the device is freed: keep it alive.
        self._pfn = _ffi.PACKET_FN(self._deliver)
        h = _ffi.handle()
        check(_ffi.lib().datum_connect_device_packets_new(self._pfn, None, queue, C.byref(h)))
        assert h.value is not None
        self._adopt(h.value)

    def _deliver(self, _user_data: int | None, packet: C._Pointer[C.c_uint8], n: int) -> None:
        _ffi.in_callback.active = True
        try:
            self._on_packet(C.string_at(packet, n))
        except Exception:  # an exception must not unwind into the library
            logging.getLogger("datum_connect").exception("packet handler failed")
        finally:
            _ffi.in_callback.active = False

    def send(self, packet: bytes | bytearray | memoryview) -> None:
        """Queues a copy of ``packet`` for the tunnel without blocking.

        Raises :class:`~datum_connect.QueueFullError` when the queue is
        full; the packet is then not queued.
        """
        b = bytes(packet)
        with self._h.use() as p:
            check(_ffi.lib().datum_connect_device_packets_send(p, b, len(b)))
