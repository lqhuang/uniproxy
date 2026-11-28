from __future__ import annotations

from typing import Literal

from attrs import define

from uniproxy.singbox.base import AbstractSingBox
from uniproxy.singbox.shared.mixin import (
    DialableMixin,
    DialFieldsMixin,
    ListenFieldsMixin,
)

from .mixin import QuicFieldsMixin
from .tls import OutboundTLS


@define()
class DerpNode(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tailcat/#derp_servers
    2. https://pkg.go.dev/tailscale.com/tailcfg#DERPNode
    """

    name: str
    """Name is a unique node name (across all regions)."""

    host_name: str
    """Host name of the remote DERP server."""

    cert_name: str | None = None
    """TLS certificate name to verify for the DERP server."""

    ipv4: str | None = None
    """IPv4 address of the DERP server."""

    ipv6: str | None = None
    """IPv6 address of the DERP server."""

    derp_port: int | None = None
    """TCP port of the DERP service."""

    stun_port: int | None = None
    """UDP port of the STUN service."""

    stun_only: bool | None = None
    """Marks a node as only a STUN server and not a DERP server."""


@define(slots=False)
class _DerpVerifyClientUrlMixin:
    url: str
    """URL used to verify a connecting DERP client."""


@define()
class DerpVerifyClientUrl(QuicFieldsMixin, _DerpVerifyClientUrlMixin, AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/service/derp/#verify_client_url
    """


@define(slots=False)
class _DerpMeshMixin:
    host: str | None = None
    """Host name of the remote DERP server."""

    tls: OutboundTLS | None = None
    """
    TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#inbound).
    """


@define()
class DerpMesh(DialFieldsMixin, _DerpMeshMixin, DialableMixin, AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/service/derp/#mesh_with
    """


@define(slots=False)
class _DerpStunMixin:
    enabled: bool
    """Enable the STUN listener."""

    listen: str | None = None
    """Required STUN server listen address, default to `::`."""

    listen_port: int | None = None
    """Required STUN server listen port, default to `3478`."""


@define()
class DerpStun(ListenFieldsMixin, _DerpStunMixin, AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/service/derp/#stun
    """
