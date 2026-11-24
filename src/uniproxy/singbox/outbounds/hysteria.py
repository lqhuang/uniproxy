from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, ClassVar, Literal, NewType, TypeGuard, assert_never
from uniproxy.typing import ServerAddress, ShadowsocksCipher

from attrs import define, field

from uniproxy.singbox.http_clients import HttpClientTag, from_http_client_or_tagstr
from uniproxy.uniproxy.typing import VmessCipher
from uniproxy.versions import VersionInfo, version_info

from ..base import AbstractSingBox, BaseOutbound
from ..http_clients import HttpClient
from ..shared import (
    DialableMixin,
    DialFieldsMixin,
    HttpTransportFieldsMixin,
    OutboundMultiplex,
    OutboundTLS,
    UdpOverTcp,
    V2RayTransport,
)
from ..typing import Network
from .core import (
    OutboundTag,
    from_outbound_or_tagstr,
    map_from_outbound_or_tagstr,
    maybe_from_outbound_or_tagstr,
)


@define(slots=False)
class _HysteriaMixin:
    server_ports: Sequence[str] | None = None
    """Server port range list."""

    hop_interval: str | None = None
    """Port hopping interval."""

    up: int | str | None = None
    """Upload bandwidth limit with an explicit unit, such as `100 Mbps`."""

    up_mbps: int | None = None
    """Upload bandwidth limit in megabits per second."""

    down: int | str | None = None
    """Download bandwidth limit with an explicit unit, such as `100 Mbps`."""

    down_mbps: int | None = None
    """Download bandwidth limit in megabits per second."""

    obfs: str | None = None
    """Obfuscated password."""

    auth: str | Sequence[int] | None = None
    """Authentication password, in base64."""

    auth_str: str | None = None
    """Authentication password."""

    network: Network | Sequence[Network] | None = None
    """Enabled network."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    idle_timeout: str | None = None
    """Idle connection timeout, in golang's Duration format."""

    keep_alive_period: str | None = None
    """Keep alive period, in golang's Duration format."""

    stream_receive_window: int | str | None = None
    """Stream-level flow-control receive window size."""

    connection_receive_window: int | str | None = None
    """Connection-level flow-control receive window size."""

    max_concurrent_streams: int | None = None
    """Maximum concurrent streams per connection."""

    initial_packet_size: int | None = None
    """Initial QUIC packet size."""

    disable_path_mtu_discovery: bool | None = None
    """Disable QUIC path MTU discovery."""

    # recv_window_conn: int | None = field(
    #     default=None, metadata=version_info(deprecated=(1, 14, 0))
    # )
    # """Deprecated receive window; use `stream_receive_window` instead."""
    # recv_window: int | None = field(
    #     default=None, metadata=version_info(deprecated=(1, 14, 0))
    # )
    # """Deprecated receive window; use `connection_receive_window` instead."""
    # disable_mtu_discovery: bool | None = field(
    #     default=None, metadata=version_info(deprecated=(1, 14, 0))
    # )
    # """Deprecated MTU discovery switch; use `disable_path_mtu_discovery` instead."""


@define()
class HysteriaOutbound(DialFieldsMixin, _HysteriaMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a Hysteria proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria/
    """

    type: Literal["hysteria"] = "hysteria"


@define()
class Hysteria2RealmPortMapping(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#realmport_mapping
    """

    enabled: bool | None = None
    """Enable port mapping."""
    timeout: str | None = None
    """Timeout for gateway discovery and mapping operations."""
    lifetime: str | None = None
    """Lease lifetime of the mapping."""


@define()
class Hysteria2Realm(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#realm
    """

    server_url: str | None = None
    """Realm rendezvous service URL."""
    token: str | None = None
    """
    Bearer token for the realm. Must match one of `users[].token` configured on the realm.
    """
    realm_id: str | None = None
    """The same slot identifier the target Hysteria2 server registered."""
    stun_servers: Sequence[str] | None = None
    """
    List of STUN servers (`host` or `host:port`) used to discover this client's public addresses.
    """
    ip_version: Literal[0, 4, 6] | None = None
    """
    Restrict realm connections (STUN, hole punching, and the resulting QUIC path) to a single IP version.
    """
    port_mapping: Hysteria2RealmPortMapping | None = None
    """Maintain a UDP port mapping on the local gateway via UPnP or NAT-PMP."""
    http_client: HttpClientTag | None = field(
        default=None, converter=from_http_client_or_tagstr
    )
    """HTTP client used to talk to the realm."""


@define(slots=False)
class _BaseHysteria2Obfs(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#obfstype
    """

    password: str
    """QUIC traffic obfuscator password."""


class Hysteria2SalamanderObfs(_BaseHysteria2Obfs):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#obfstype
    """

    type: Literal["salamander"] = "salamander"


class Hysteria2GeckoObfs(_BaseHysteria2Obfs):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#obfstype
    """

    min_packet_size: int | None = None
    """Minimum on-wire packet size in bytes. Gecko only."""
    max_packet_size: int | None = None
    """Maximum on-wire packet size in bytes. Gecko only."""

    type: Literal["gecko"] = "gecko"


type Hysteria2Obfs = Hysteria2SalamanderObfs | Hysteria2GeckoObfs


@define(slots=True)
class _Hysteria2Mixin:
    server_ports: Sequence[str] | None = None
    """Server port range list."""

    hop_interval: str | None = None
    """Port hopping interval."""

    hop_interval_max: str | None = None
    """Maximum port hopping interval, used for randomization."""

    up_mbps: int | None = None
    """Upload bandwidth limit in megabits per second."""

    down_mbps: int | None = None
    """Download bandwidth limit in megabits per second."""

    obfs: Hysteria2Obfs | None = None
    """QUIC traffic obfuscation settings."""

    password: str | None = None
    """Authentication password."""

    network: Network | Sequence[Network] | None = None
    """Enabled network."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    idle_timeout: str | None = None
    """Idle connection timeout, in golang's Duration format."""

    keep_alive_period: str | None = None
    """Keep alive period, in golang's Duration format."""

    stream_receive_window: int | str | None = None
    """Stream-level flow-control receive window size."""

    connection_receive_window: int | str | None = None
    """Connection-level flow-control receive window size."""

    max_concurrent_streams: int | None = None
    """Maximum concurrent streams per connection."""

    initial_packet_size: int | None = None
    """Initial QUIC packet size."""

    disable_path_mtu_discovery: bool | None = None
    """Disable QUIC path MTU discovery."""

    bbr_profile: Literal["standard", "conservative", "aggressive"] | None = None
    """BBR congestion control algorithm profile, one of `conservative` `standard` `aggressive`."""

    brutal_debug: bool | None = None
    """Enable debug information logging for Hysteria Brutal CC."""

    disable_chrome_parrot: bool | None = None
    """Disable Chrome QUIC fingerprint parroting."""

    realm: Hysteria2Realm | None = None
    """Connect to a Hysteria2 server through a Hysteria Realm rendezvous service."""


@define()
class Hysteria2Outbound(DialFieldsMixin, _Hysteria2Mixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a Hysteria2 proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/
    """

    type: Literal["hysteria2"] = "hysteria2"
