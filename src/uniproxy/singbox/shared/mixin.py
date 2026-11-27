from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Literal

from ipaddress import IPv4Address, IPv6Address

from attrs import define, field

from uniproxy.utils import maybe_to_tag
from uniproxy.versions import version_info

from ..base import BaseDnsServer, BaseInbound, BaseOutbound
from ..typing import NatBehavior
from .common import DomainResolver, DomainResolverMap


@define(slots=False)
class ListenableMixin:
    listen: str
    """Listen address."""

    listen_port: int
    """Listen port."""


@define(slots=False)
class DialableMixin:
    server: str
    """The server address."""

    server_port: int
    """The server port."""


@define(slots=False)
class Http2FieldsMixin:
    idle_timeout: str | None = None
    """Idle connection timeout, in golang's Duration format."""

    keep_alive_period: str | None = None
    """Keep alive period, in golang's Duration format."""

    stream_receive_window: int | str | None = None
    """
    HTTP2 stream-level flow-control receive window size.

    Accepts memory size format, e.g. `"64 MB"`.
    """

    connection_receive_window: int | str | None = None
    """
    HTTP2 connection-level flow-control receive window size.

    Accepts memory size format, e.g. `"64 MB"`.
    """

    max_concurrent_streams: int | None = None
    """Maximum concurrent streams per connection."""


@define(slots=False)
class QuicFieldsMixin(Http2FieldsMixin):
    """QUIC (HTTP/3) fields on the HTTP inbound and outbound (not HTTP clients)."""

    initial_packet_size: int | None = None
    """Initial QUIC packet size."""

    disable_path_mtu_discovery: bool | None = None
    """Disable QUIC path MTU discovery."""


@define(slots=False)
class ListenFieldsMixin:
    bind_interface: str | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """The network interface to bind to."""
    routing_mark: str | int | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """Linux routing mark to apply to packets."""
    reuse_addr: bool | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """Reuse listener address."""
    netns: str | None = field(default=None, metadata=version_info(since=(1, 12, 0)))
    """Linux network namespace to use for the socket."""
    disable_tcp_keep_alive: bool | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Disable TCP keep alive."""
    tcp_keep_alive: str | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Idle time before the first TCP keepalive probe."""
    tcp_keep_alive_interval: str | None = None
    """TCP keep alive interval."""
    tcp_fast_open: bool | None = None
    """Enable TCP Fast Open."""

    tcp_multi_path: bool | None = None
    """Enable TCP Multi Path."""

    udp_fragment: bool | None = None
    """Enable UDP fragmentation."""

    udp_timeout: str | None = None
    """
    UDP NAT expiration time in seconds.

    `5m` is used by default.
    """

    detour: BaseInbound | str | None = field(default=None, converter=maybe_to_tag)
    """
    If set, connections will be forwarded to the specified inbound.

    Requires target inbound support, see Injectable.
    """

    # sniff: bool | None = None
    # """Enable sniffing."""

    # sniff_override_destination: bool | None = None
    # """
    # Override the connection destination address with the sniffed domain.

    # If the domain name is invalid (like tor), this will not work.
    # """

    # sniff_timeout: str | None = None
    # """
    # Timeout for sniffing.

    # 300ms is used by default.
    # """

    # domain_strategy: DnsStrategy | None = None
    # """
    # One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.

    # If set, the requested domain name will be resolved to IP before routing.

    # If `sniff_override_destination` is in effect, its value will be taken as a fallback.
    # """

    # udp_disable_domain_unmapping: bool | None = None
    # """
    # If enabled, for UDP proxy requests addressed to a domain, the original
    # packet address will be sent in the response instead of the mapped domain.

    # This option is used for compatibility with clients that do not support
    # receiving UDP packets with domain addresses, such as Surge.
    # """


@define(slots=False)
class DialFieldsMixin:
    """
    ```json
    {
      "detour": "upstream-out",
      "bind_interface": "en0",
      "inet4_bind_address": "0.0.0.0",
      "inet6_bind_address": "::",
      "routing_mark": 1234,
      "reuse_addr": false,
      "connect_timeout": "5s",
      "tcp_fast_open": false,
      "tcp_multi_path": false,
      "udp_fragment": false,
      "domain_strategy": "prefer_ipv6",
      "fallback_delay": "300ms"
    }
    ```
    -bind_interface
    -bind_address
    -routing_mark
    -reuse_addr
    -tcp_fast_open
    -tcp_multi_path
    -udp_fragment
    -connect_timeout"""

    detour: BaseOutbound | str | None = field(default=None, converter=maybe_to_tag)
    """The tag of the upstream outbound."""

    bind_interface: str | None = None
    """The network interface to bind to."""

    inet4_bind_address: str | IPv4Address | None = None
    """The IPv4 address to bind to."""

    inet6_bind_address: str | IPv6Address | None = None
    """The IPv6 address to bind to."""

    bind_address_no_port: bool | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Defer allocating an ephemeral source port until the connection is made."""
    netns: str | None = field(default=None, metadata=version_info(since=(1, 12, 0)))
    """Linux network namespace to use for the socket."""
    protect_path: str | None = None
    """Unix socket path used to protect sockets from being routed back through a VPN."""
    disable_tcp_keep_alive: bool | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Disable TCP keep alive."""
    tcp_keep_alive: str | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Idle time before the first TCP keepalive probe."""
    tcp_keep_alive_interval: str | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """TCP keep alive interval."""
    network_strategy: Literal["default", "hybrid", "fallback"] | None = field(
        default=None, metadata=version_info(since=(1, 11, 0))
    )
    """Strategy for selecting the network interface for connections."""
    network_type: str | Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 11, 0))
    )
    """
    Network types to use when using `default` or `hybrid` network strategy or preferred network types to use when using `fallback` network strategy.
    """
    fallback_network_type: str | Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 11, 0))
    )
    """
    Fallback network types when preferred networks are unavailable or timeout when using `fallback` network strategy.
    """
    routing_mark: str | int | None = None
    """
    > [!NOTE]
    > Only supported on Linux.

    Set netfilter routing mark.
    """

    reuse_addr: bool | None = None
    """Reuse listener address."""

    tcp_fast_open: bool | None = None
    """Enable TCP Fast Open."""

    tcp_multi_path: bool | None = None
    """Enable TCP Multi Path."""

    udp_fragment: bool | None = None
    """Enable UDP fragmentation."""

    connect_timeout: str | None = None
    """
    Connect timeout, in golang's Duration format.

    A duration string is a possibly signed sequence of decimal numbers,
    each with optional fraction and a unit suffix, such as "300ms", "-1.5h" or "2h45m".
    Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".
    """

    domain_strategy: (
        Literal["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"] | None
    ) = field(
        default=None, metadata=version_info(deprecated=(1, 12, 0), removed=(1, 14, 0))
    )
    """Available values: `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`."""

    domain_resolver: DomainResolver | DomainResolverMap | BaseDnsServer | str | None = (
        field(
            default=None,
            converter=lambda value: (
                value.to_tag if isinstance(value, BaseDnsServer) else value
            ),
            metadata=version_info(since=(1, 12, 0)),
        )
    )
    """
    Set domain resolver to use for resolving domain names.

    This option uses the same format as the [route DNS rule action](https://sing-box.sagernet.org/configuration/dns/rule_action/#route) without the `action` field.

    Setting this option directly to a string is equivalent to setting `server` of this options.

    | Outbound/Endpoints | Effected domains
    | :----------------- | ---------------------------------------
    | `direct`           | Domain in request
    | others             | Domain in server address
    """

    fallback_delay: str | None = field(
        default=None, metadata=version_info(since=(1, 11, 0))
    )
    """
    The length of time to wait before spawning a RFC 6555 Fast Fallback connection.
    That is, is the amount of time to wait for connection to succeed before assuming
    that IPv4/IPv6 is misconfigured and falling back to other type of addresses.
    If zero, a default delay of 300ms is used.

    Only take effect when `domain_strategy` is set.
    """

    def __attrs_post_init__(self):
        if self.detour and self.bind_interface:
            raise ValueError("'detour' and 'bind_interface' are mutually exclusive.")


@define(slots=False)
class UdpNatFieldsMixin:
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/udp-nat/
    """

    udp_timeout: str | int | None = None
    """
    UDP NAT expiration time.

    `5m` will be used by default.
    """

    udp_mapping: NatBehavior | None = None
    """
    UDP NAT mapping behavior.

    `endpoint_independent` is used by default.
    """

    udp_filtering: NatBehavior | None = None
    """
    UDP NAT filtering behavior.

    `endpoint_independent` is used by default.
    """
    udp_nat_max: int | None = None
    """
    Maximum number of UDP NAT sessions.

    When the limit is reached, the least recently used session is closed.

    When unset or set to `0`, `4096` is used on iOS. On other platforms, a
    value from `4096` to `16384` is selected based on total memory; `16384` is
    used if total memory cannot be detected.
    """
