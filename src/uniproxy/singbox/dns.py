from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar, Literal

from attrs import define, field

from uniproxy.utils import maybe_to_tag
from uniproxy.versions import VersionInfo, version_info

from .base import AbstractSingBox, BaseDnsServer
from .dns_rules import DnsAction
from .shared import DialFieldsMixin, OutboundTLS

# DNS
type DnsReturnCode = Literal[
    "rcode://success",
    "rcode://format_error",
    "rcode://server_failure",
    "rcode://name_error",
    "rcode://not_implemented",
    "rcode://refused",
]
type DnsStrategy = Literal[
    "as_is", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"
]


@define
class OptimisticCache(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/#optimistic
    """

    enabled: bool | None = None
    """Enable optimistic DNS caching."""
    timeout: str | None = None
    """Maximum time after expiry that a stale cache entry can be returned."""


@define
class DNS(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/
    """

    servers: Sequence[DnsServer] | None = None
    """DNS servers available for resolution."""
    fakeip: LegacyFakeIP | None = field(
        default=None, metadata=version_info(deprecated=(1, 12, 0), removed=(1, 14, 0))
    )
    """Legacy global FakeIP configuration."""

    rules: Sequence[DnsAction] | None = None
    """Ordered rules for selecting or modifying DNS responses."""

    final: str | BaseDnsServer | None = field(default=None, converter=maybe_to_tag)
    """
    Default dns server tag. The first server will be used if empty.
    """

    strategy: DnsStrategy | None = None
    """
    Default domain strategy for resolving the domain names.

    One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.

    Take no effect if `server.strategy` is set.
    """

    disable_cache: bool | None = None
    """
    Disable dns cache.
    """

    disable_expire: bool | None = None
    """
    Disable dns cache expire.
    """

    independent_cache: bool | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0), removed=(1, 16, 0))
    )
    """
    Make each DNS server's cache independent for special purposes. If enabled, will slightly degrade performance.
    """

    cache_capacity: int | None = field(
        default=None, metadata=version_info(since=(1, 11, 0))
    )
    """
    LRU cache capacity.

    Value less than 1024 will be ignored.
    """

    optimistic: bool | OptimisticCache | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """
    > [!NEW] Since sing-box 1.14.0

    Enable optimistic DNS caching. When a cached DNS entry has expired but is still within the timeout window, the stale response is returned immediately while a background refresh is triggered.

    Conflict with disable_cache and disable_expire.

    Accepts a boolean or an object. When set to true, the default timeout of 3d is used.

    ```json
    {
      "enabled": true,
      "timeout": "3d"
    }
    ```
    """

    timeout: str | None = field(default=None, metadata=version_info(since=(1, 14, 0)))
    """The maximum time an expired cache entry can be served optimistically."""

    # Stores a reverse mapping of IP addresses after responding to a DNS query
    # in order to provide domain names when routing.
    #
    # Since this process relies on the act of resolving domain names by
    # an application before making a request, it can be problematic in
    # environments such as macOS, where DNS is proxied and cached by
    # the system.
    reverse_mapping: bool | None = None
    """
    Stores a reverse mapping of IP addresses after responding to a DNS query in order to provide domain names when routing.
    """

    # > Since `sing-box`  1.9.0
    #
    # Append a `edns0-subnet`` OPT extra record with the specified IP address to every query by default.
    #
    # Can be overrides by `servers.[].client_subnet`` or `rules.[].client_subnet`.
    client_subnet: str | None = field(
        default=None, metadata=version_info(since=(1, 9, 0))
    )
    """
    Append a `edns0-subnet` OPT extra record with the specified IP prefix to every query by default.
    """


# @define
# class LegacyDnsServer(AbstractSingBox):
#     """
#     Deprecate since 1.11.0, remove in 1.13.0
#     """

#     address: str | DnsReturnCode | Literal["local", "dhcp://auto", "fakeip"]

#     # Required if address contains domain
#     #
#     # Tag of a another server to resolve the domain name in the address.
#     address_resolver: BaseDnsServer | str | None = field(
#         default=None, converter=maybe_to_str
#     )

#     # The domain strategy for resolving the domain name in the address.
#     # One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.
#     # `dns.strategy` will be used if empty.
#     address_strategy: str | None = None

#     # Default domain strategy for resolving the domain names.
#     # One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.
#     # Take no effect if overridden by other settings.
#     strategy: DnsStrategy | None = None

#     # Tag of an outbound for connecting to the dns server.
#     #
#     # Default outbound will be used if empty.
#     detour: BaseOutbound | str | None = field(default=None, converter=maybe_to_str)

#     client_subnet: str | None = None


@define
class LocalDnsServer(DialFieldsMixin, BaseDnsServer):
    """
    ```json
    {
      "type": "local",
      "tag": "",
      // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/local/
    """

    neighbor_domain: str | list[str] | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """Domain suffixes eligible for local neighbor name resolution."""

    prefer_go: bool | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Prefer the Go resolver over the native system resolver when available."""

    type: Literal["local"] = "local"
    """Selects `local` for the `type` field."""


@define(slots=False)
class _BaseConn(BaseDnsServer):
    server: str
    """The address of the DNS server."""

    server_port: int | None = None
    """The port of the DNS server."""


@define
class UdpDnsServer(DialFieldsMixin, _BaseConn):
    """
    ```json
    {
        "type": "udp",
        "tag": "",

        "server": "",
        "server_port": 53,

        // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/udp/
    """

    type: Literal["udp"] = "udp"
    """Selects `udp` for the `type` field."""


@define
class TlsDnsServer(DialFieldsMixin, _BaseConn):
    """
    ```json
    {
        "type": "udp",
        "tag": "",

        "server": "",
        "server_port": 853,

        "tls": {},

        // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/tls/
    """

    tls: OutboundTLS | None = None
    """
    TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#outbound).
    """

    type: Literal["tls"] = "tls"
    """Selects `tls` for the `type` field."""


@define
class QuicDnsServer(DialFieldsMixin, _BaseConn):
    """
    ```json
    {
        "type": "quic",
        "tag": "",

        "server": "",
        "server_port": 853,

        "tls": {},

        // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/quic/
    """

    tls: OutboundTLS | None = None
    """
    TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#outbound).
    """

    type: Literal["quic"] = "quic"
    """Selects `quic` for the `type` field."""


@define
class HttpsDnsServer(DialFieldsMixin, _BaseConn):
    """
    ```json
    {
        "type": "https",
        "tag": "",

        "server": "",
        "server_port": 443,

        "path": "",
        "headers": {},

        "tls": {},

        // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/https/
    """

    method: str | None = None
    """HTTP method for DNS-over-HTTPS requests."""

    path: str | None = None
    """The path of the DNS server."""

    headers: dict[str, str] | None = None
    """Additional headers to be sent to the DNS server."""

    tls: OutboundTLS | None = None
    """
    TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#outbound).
    """

    type: Literal["https"] = "https"
    """Selects `https` for the `type` field."""


@define
class H3DnsServer(DialFieldsMixin, _BaseConn):
    """
    ```json
    {
        "type": "h3",
        "tag": "",

        "server": "",
        "server_port": 443,

        "path": "",
        "headers": {},

        "tls": {},

        // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/http3/
    """

    method: str | None = None
    """HTTP method for DNS-over-HTTP/3 requests."""

    path: str | None = None
    """The path of the DNS server."""

    headers: dict[str, str] | None = None
    """Additional headers to be sent to the DNS server."""

    tls: OutboundTLS | None = None
    """
    TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#outbound).
    """

    type: Literal["h3"] = "h3"
    """Selects `h3` for the `type` field."""


@define
class FakeIPDnsServer(BaseDnsServer):
    """
    ```json
    {
      "dns": {
        "servers": [
          {
            "type": "fakeip",
            "tag": "",

            "inet4_range": "198.18.0.0/15",
            "inet6_range": "fc00::/18"
          }
        ]
      }
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/fakeip/
    """

    inet4_range: str | None = None
    """IPv4 address range for FakeIP."""

    inet6_range: str | None = None
    """IPv6 address range for FakeIP."""

    type: Literal["fakeip"] = "fakeip"
    """Selects `fakeip` for the `type` field."""


@define
class DhcpDnsServer(DialFieldsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/dhcp/
    """

    prefer_go: bool | None = None
    """Prefer the Go resolver over the native system resolver when available."""

    neighbor_domain: str | list[str] | None = None
    """Domain suffixes eligible for local neighbor name resolution."""

    interface: str | None = None
    """Interface name to listen on."""

    type: Literal["dhcp"] = "dhcp"
    """Selects `dhcp` for the `type` field."""


@define
class HostsDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/hosts/
    """

    path: str | list[str] | None = None
    """List of paths to hosts files."""

    predefined: dict[str, str | list[str]] | None = None
    """Predefined hosts."""

    type: Literal["hosts"] = "hosts"
    """Selects `hosts` for the `type` field."""


@define
class MdnsDnsServer(DialFieldsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/mdns/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 14, 0)}

    prefer_go: bool | None = None
    """Prefer the Go resolver over the native system resolver when available."""

    neighbor_domain: str | list[str] | None = None
    """Domain suffixes eligible for local neighbor name resolution."""

    interface: str | list[str] | None = None
    """List of network interface names to send mDNS queries on."""

    type: Literal["mdns"] = "mdns"
    """Selects `mdns` for the `type` field."""


@define
class OpenconnectDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/openconnect/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 14, 0)}

    endpoint: str | None = None
    """
    The tag of the [OpenConnect Endpoint](https://sing-box.sagernet.org/configuration/endpoint/openconnect).
    """

    accept_default_resolvers: bool | None = None
    """Accept the general resolvers pushed by the VPN server for unmatched queries."""

    accept_search_domain: bool | None = None
    """
    When enabled and pushed search domains are available, single-label queries (for example, `intranet`) are retried with each search domain until one resolves.
    """

    type: Literal["openconnect"] = "openconnect"
    """Selects `openconnect` for the `type` field."""


@define
class OpenvpnDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/openvpn/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 14, 0)}

    endpoint: str | None = None
    """
    The tag of the [OpenVPN Client Endpoint](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client).
    """

    accept_default_resolvers: bool | None = None
    """
    Use pushed resolvers for queries that do not match a pushed `resolve-domains`, `DOMAIN-ROUTE`, or search-domain suffix.
    """

    accept_search_domain: bool | None = None
    """
    When enabled and pushed search domains are available, single-label queries (for example, `intranet`) are retried with each search domain until one resolves.
    """

    type: Literal["openvpn"] = "openvpn"
    """Selects `openvpn` for the `type` field."""


@define
class ResolvedDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/resolved/
    """

    service: str | None = None
    """
    The tag of the [Resolved Service](https://sing-box.sagernet.org/configuration/service/resolved).
    """

    accept_default_resolvers: bool | None = None
    """
    Indicates whether the default DNS resolvers should be accepted for fallback queries in addition to matching domains.
    """

    type: Literal["resolved"] = "resolved"
    """Selects `resolved` for the `type` field."""


@define
class TailscaleDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/tailscale/
    """

    endpoint: str | None = None
    """
    The tag of the [Tailscale Endpoint](https://sing-box.sagernet.org/configuration/endpoint/tailscale).
    """

    accept_default_resolvers: bool | None = None
    """
    Indicates whether default DNS resolvers should be accepted for fallback queries in addition to MagicDNS.
    """

    accept_search_domain: bool | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """
    When enabled, single-label queries (e.g. `my-device`) are retried against each Tailscale search domain until one resolves.
    """

    type: Literal["tailscale"] = "tailscale"
    """Selects `tailscale` for the `type` field."""


@define
class TcpDnsServer(DialFieldsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/tcp/
    """

    server: str | None = None
    """The address of the DNS server."""

    server_port: int | None = None
    """The port of the DNS server."""

    type: Literal["tcp"] = "tcp"
    """Selects `tcp` for the `type` field."""


@define
class LegacyFakeIP(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/fakeip/
    """

    enabled: bool | None = None
    """Enable FakeIP service."""
    inet4_range: str | None = None
    """IPv4 address range for FakeIP."""
    inet6_range: str | None = None
    """IPv6 address range for FakeIP."""


type DnsServer = (
    DhcpDnsServer
    | HostsDnsServer
    | MdnsDnsServer
    | OpenconnectDnsServer
    | OpenvpnDnsServer
    | ResolvedDnsServer
    | TailscaleDnsServer
    | TcpDnsServer
    | LocalDnsServer
    | UdpDnsServer
    | TlsDnsServer
    | QuicDnsServer
    | HttpsDnsServer
    | H3DnsServer
    | FakeIPDnsServer
)
