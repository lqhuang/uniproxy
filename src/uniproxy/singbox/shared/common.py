from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, ClassVar, Literal, TypedDict, override
from uniproxy.typing import ServerAddress

from attrs import define, field

from uniproxy.abc import BaseTaggable
from uniproxy.utils import to_tag
from uniproxy.versions import VersionInfo

from ..base import AbstractSingBox, BaseDnsServer
from .mixin import DialFieldsMixin

if TYPE_CHECKING:
    from ..dns import DnsStrategy


@define(kw_only=True)
class TcpBrutal(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/tcp-brutal/
    """

    enabled: bool | None = None
    """Enable TCP Brutal congestion control algorithm."""

    up_mbps: int | None = None
    """Upload and download bandwidth, in Mbps."""

    down_mbps: int | None = None
    """Upload and download bandwidth, in Mbps."""


@define(slots=False)
class InboundMultiplex:
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/multiplex/#inbound-fields
    """

    enabled: bool | None = None
    """Enable multiplex support."""

    padding: bool | None = None
    """If enabled, non-padded connections will be rejected."""

    brutal: TcpBrutal | None = None
    """
    See [TCP Brutal](https://sing-box.sagernet.org/configuration/shared/tcp-brutal/) for details.
    """


@define(slots=False)
class OutboundMultiplex:
    """
    ```json
    {
        "enabled": true,
        "protocol": "smux",
        "max_connections": 4,
        "min_streams": 4,
        "max_streams": 0,
        "padding": false,
        "brutal": {},
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/shared/multiplex/#outbound-fields
    """

    enabled: bool | None = None
    """Enable multiplex."""

    protocol: Literal["smux", "yamux", "h2mux"] | None = None
    """
    Multiplex protocol.

    | Protocol | Description                        |
    | -------- | ---------------------------------- |
    | smux     | https://github.com/xtaci/smux      |
    | yamux    | https://github.com/hashicorp/yamux |
    | h2mux    | https://golang.org/x/net/http2     |

    `h2mux` is used by default.
    """

    max_connections: int | None = None
    """Max connections. Conflict with `max_streams`."""

    min_streams: int | None = None
    """
    Minimum multiplexed streams in a connection before opening a new connection.

    Conflict with `max_streams`.
    """

    max_streams: int | None = None
    """
    Maximum multiplexed streams in a connection before opening a new connection.

    Conflict with `max_connections` and `min_streams`.
    """

    padding: bool | None = None
    """Enable padding for each stream."""

    brutal: TcpBrutal | None = None
    """See TCP Brutal for details."""


@define
class PlatformHttpProxy(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tun/#platformhttp_proxy
    """

    server: ServerAddress
    """HTTP proxy server address."""

    server_port: int
    """HTTP proxy server port."""

    enabled: bool | None = None
    """Enable system HTTP proxy."""

    bypass_domain: Sequence[str] | None = None
    """
    > [!WARN]
    >
    > On Apple platforms, `bypass_domain` items matches hostname **suffixes**.

    Hostnames that bypass the HTTP proxy.
    """

    match_domain: Sequence[str] | None = None
    """
    > [!WARN]
    > Only supported in graphical clients on Apple platforms.

    Hostnames that use the HTTP proxy.
    """


@define
class Platform(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tun/#platform
    """

    http_proxy: PlatformHttpProxy
    """System HTTP proxy settings."""


@define
class DomainResolver(AbstractSingBox):
    """
    Set domain resolver to use for resolving domain names.

    This option uses the same format as the [route DNS rule action](https://sing-box.sagernet.org/configuration/dns/rule_action/#route) without the `action` field.

    ```json
    {
        "server": "",
        "strategy": "",
        "disable_cache": false,
        "rewrite_ttl": null,
        "client_subnet": null
    }
    ```

    Setting this option directly to a string is equivalent to setting `server` of this options.


    | Outbound/Endpoints | Effected domains         |
    | ------------------ | ------------------------ |
    | `direct`           | Domain in request        |
    | others             | Domain in server address |

    References:

    1. https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver
    """

    server: BaseDnsServer | str = field(converter=to_tag)
    """Tag of target server."""

    strategy: DnsStrategy | None = None
    """
    Set domain strategy for this query.

    One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.
    """

    disable_cache: bool | None = None
    """Disable cache and save cache in this query."""

    timeout: str | None = None
    """Override the DNS query timeout for matched queries."""

    disable_optimistic_cache: bool | None = None
    """Disable optimistic DNS caching in this query."""

    rewrite_ttl: int | None = None
    """Rewrite TTL in DNS responses."""

    client_subnet: str | None = None
    """
    Append a `edns0-subnet` OPT extra record with the specified IP prefix to every query by default.

    If value is an IP address instead of prefix, `/32` or `/128` will be appended automatically.

    Will overrides `dns.client_subnet`.
    """


class DomainResolverMap(TypedDict):
    """
    Set domain resolver to use for resolving domain names.

    This option uses the same format as the [route DNS rule action](https://sing-box.sagernet.org/configuration/dns/rule_action/#route) without the `action` field.

    ```json
    {
        "server": "",
        "strategy": "",
        "disable_cache": false,
        "rewrite_ttl": null,
        "client_subnet": null
    }
    ```

    Setting this option directly to a string is equivalent to setting `server` of this options.


    | Outbound/Endpoints | Effected domains         |
    | ------------------ | ------------------------ |
    | `direct`           | Domain in request        |
    | others             | Domain in server address |

    References:

    1. https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver
    """

    server: str
    """Tag of target server."""

    strategy: DnsStrategy | None
    """
    Set domain strategy for this query.

    One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.
    """

    disable_cache: bool | None
    """Disable cache and save cache in this query."""

    timeout: str | None
    """Override the DNS query timeout for matched queries."""

    disable_optimistic_cache: bool | None
    """Disable optimistic DNS caching in this query."""

    rewrite_ttl: int | None
    """Rewrite TTL in DNS responses."""

    client_subnet: str | None
    """
    Append a `edns0-subnet` OPT extra record with the specified IP prefix to every query by default.

    If value is an IP address instead of prefix, `/32` or `/128` will be appended automatically.

    Will overrides `dns.client_subnet`.
    """


class UdpOverTcp(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/
    """

    enabled: bool | None
    """Enable the UDP over TCP protocol."""

    version: Literal[1, 2] | None
    """The protocol version, `1` or `2`. Version `2` is used by default."""


@define(slots=False)
class _BaseNetworkNamespace(BaseTaggable, AbstractSingBox):
    __version_info__: ClassVar[VersionInfo] = {"since": (1, 14, 0)}

    tag: str

    @property
    @override
    def to_tag(self) -> str:
        return self.tag


@define()
class DefaultNetworkNamespace(_BaseNetworkNamespace, AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/network-namespace/default/
    """

    path: str
    """Name or path of the network namespace, for example `sing` or `/run/netns/sing`."""

    type: Literal["default"] | None = None


@define()
class UnshareNetworkNamespace(_BaseNetworkNamespace):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/network-namespace/unshare/
    """

    pid_file: str | None = None
    """
    If set, the PID of the process holding the namespace open is written to this path.
    """

    type: Literal["unshare"] = "unshare"
    """Selects `unshare` for the `type` field."""


type NetworkNamespace = DefaultNetworkNamespace | UnshareNetworkNamespace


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


@define()
class Dialer(DialFieldsMixin, AbstractSingBox):
    pass
