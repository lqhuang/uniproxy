from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Literal, NewType, assert_never

from attrs import define, field

from uniproxy.versions import version_info

from .base import AbstractSingBox, BaseDnsServer
from .shared.mixin import DialFieldsMixin
from .shared.tls import OutboundTLS

if TYPE_CHECKING:
    from .dns_rules import DnsAction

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

DnsServerTag = NewType("DnsServerTag", str)


def from_dns_server_or_tagstr(x: DnsServer | str) -> DnsServerTag:
    match x:
        case BaseDnsServer():
            return DnsServerTag(x.to_tag)
        case str():
            return DnsServerTag(x)
        case _:
            assert_never(x)


def maybe_from_dns_server_or_tagstr(x: DnsServer | str | None) -> DnsServerTag | None:
    return None if x is None else from_dns_server_or_tagstr(x)


def maybe_map_from_dns_server_or_tagstr(
    x: Sequence[DnsServer | str] | None,
) -> Sequence[DnsServerTag] | None:
    if x is None:
        return None
    if isinstance(x, str):
        raise TypeError("Expected a sequence of DNS servers or tags, not a string.")
    return tuple(from_dns_server_or_tagstr(i) for i in x)


@define
class OptimisticCache(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/#optimistic
    """

    enabled: bool | None = None
    """Return stale answers while refreshing them in the background."""

    timeout: str | None = None
    """Maximum age past expiry of a stale answer. Defaults to `3d`."""


@define
class DNS(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/
    """

    servers: Sequence[DnsServer] | None = None
    """DNS servers available for resolution. Rules and `final` reference these servers by tag."""

    # fakeip: LegacyFakeIP | None = field(
    #     default=None, metadata=version_info(deprecated=(1, 12, 0), removed=(1, 14, 0))
    # )
    # """Legacy global FakeIP configuration."""

    rules: Sequence[DnsAction] | None = None
    """Ordered rules for selecting or modifying DNS responses."""

    final: DnsServerTag | None = field(
        default=None, converter=maybe_from_dns_server_or_tagstr
    )
    """Default dns server tag. The first server will be used if empty."""

    strategy: DnsStrategy | None = None
    """
    Default domain strategy for resolving the domain names.

    One of `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.

    Take no effect if `server.strategy` is set.
    """

    disable_cache: bool | None = None
    """Disable the DNS cache. Conflicts with optimistic caching."""

    disable_expire: bool | None = None
    """Disable DNS cache expiry. Conflicts with optimistic caching."""

    independent_cache: bool | None = field(
        default=None, metadata=version_info(removed=(1, 16, 0))
    )
    """Deprecated in 1.14. Cache keys already include the DNS server tag. Omit this field."""

    cache_capacity: int | None = None
    """Maximum number of cached entries. sing-box ignores values below 1024."""

    optimistic: bool | OptimisticCache | None = None
    """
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

    timeout: str | None = None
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

    client_subnet: str | None = None
    """
    Append a `edns0-subnet`` OPT extra record with the specified IP address to every query by default.

    Can be overrides by `servers.[].client_subnet`` or `rules.[].client_subnet`.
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


@define(slots=False)
class _LocalDnsMixin:
    neighbor_domain: str | Sequence[str] | None = None
    """Domain suffixes eligible for local neighbor name resolution."""

    prefer_go: bool | None = None
    """Prefer the Go resolver over the native system resolver when available."""


@define
class LocalDnsServer(DialFieldsMixin, _LocalDnsMixin, BaseDnsServer):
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

    type: Literal["local"] = "local"


@define
class HostsDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/hosts/
    """

    path: str | Sequence[str] | None = None
    """Hosts files to read. Defaults to the system hosts file."""

    predefined: Mapping[str, str | Sequence[str]] | None = None
    """Static hostnames mapped to one or more IP addresses."""

    type: Literal["hosts"] = "hosts"


@define(slots=False)
class _RemoteDnsMixin:
    server: str
    """DNS server address. Use a domain resolver when the address needs bootstrapping."""

    server_port: int | None = None
    """Server port. Defaults to 53 for UDP/TCP, 853 for TLS/QUIC, or 443 for HTTPS/HTTP3."""


@define
class TcpDnsServer(DialFieldsMixin, _RemoteDnsMixin, BaseDnsServer):
    """DNS over TCP. See https://sing-box.sagernet.org/configuration/dns/server/tcp/."""

    type: Literal["tcp"] = "tcp"


@define
class UdpDnsServer(DialFieldsMixin, _RemoteDnsMixin, BaseDnsServer):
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


@define(slots=False)
class _TlsDnsMixin(_RemoteDnsMixin):
    tls: OutboundTLS | None = None
    """Outbound TLS settings for the DNS server connection."""


@define
class TlsDnsServer(DialFieldsMixin, _TlsDnsMixin, BaseDnsServer):
    """
    ```json
    {
        "type": "tls",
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

    type: Literal["tls"] = "tls"


@define
class QuicDnsServer(DialFieldsMixin, _TlsDnsMixin, BaseDnsServer):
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

    type: Literal["quic"] = "quic"


@define(slots=False)
class _HttpsDnsMixin(_TlsDnsMixin):
    method: str | None = None
    """Accepted by the schema; the upstream HTTPS and HTTP/3 transports send POST requests."""

    path: str | None = None
    """HTTP request path. Defaults to `/dns-query`."""

    headers: Mapping[str, str | Sequence[str]] | None = None
    """Extra request headers. A header can have more than one value."""


@define
class HttpsDnsServer(DialFieldsMixin, _HttpsDnsMixin, BaseDnsServer):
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

    type: Literal["https"] = "https"


@define
class H3DnsServer(DialFieldsMixin, _HttpsDnsMixin, BaseDnsServer):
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

    type: Literal["h3"] = "h3"


@define
class DhcpDnsServer(DialFieldsMixin, _LocalDnsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/dhcp/
    """

    interface: str | None = None
    """Network interface for DHCP; defaults to the system's default interface."""

    type: Literal["dhcp"] = "dhcp"


@define
class MdnsDnsServer(DialFieldsMixin, _LocalDnsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/mdns/
    """

    interface: str | Sequence[str] | None = None
    """Interfaces for multicast queries. By default, use all eligible non-loopback interfaces."""

    type: Literal["mdns"] = "mdns"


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
    """IPv4 prefix for FakeIP addresses, e.g. `198.18.0.0/15`."""

    inet6_range: str | None = None
    """IPv6 prefix for FakeIP addresses, e.g. `2001:2::/48`."""

    type: Literal["fakeip"] = "fakeip"


@define(slots=False)
class _EndpointDnsMixin:
    endpoint: str
    """Tag of the endpoint supplying the DNS resolvers."""

    accept_default_resolvers: bool | None = None
    """Allow fallback to the endpoint's default resolvers when its DNS policy permits it."""

    accept_search_domain: bool | None = None
    """Retry single-label queries using the endpoint's search domains."""


@define
class TailscaleDnsServer(_EndpointDnsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/tailscale/
    """

    type: Literal["tailscale"] = "tailscale"


@define
class OpenConnectDnsServer(_EndpointDnsMixin, BaseDnsServer):
    """Use the DNS policy pushed by the OpenConnect server.

    Default resolvers apply only if the server requests all DNS or supplies no split-DNS rules or suffixes.
    See https://sing-box.sagernet.org/configuration/dns/server/openconnect/.
    """

    type: Literal["openconnect"] = "openconnect"


@define
class OpenVpnDnsServer(_EndpointDnsMixin, BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/openvpn/
    """

    type: Literal["openvpn"] = "openvpn"


@define
class ResolvedDnsServer(BaseDnsServer):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/server/resolved/
    """

    service: str
    """Tag of the resolved service."""

    accept_default_resolvers: bool | None = None
    """Also use default-route resolvers for queries outside the service's matching domains."""

    type: Literal["resolved"] = "resolved"


type DnsServer = (
    LocalDnsServer
    | HostsDnsServer
    | TcpDnsServer
    | UdpDnsServer
    | TlsDnsServer
    | QuicDnsServer
    | HttpsDnsServer
    | H3DnsServer
    | DhcpDnsServer
    | MdnsDnsServer
    | FakeIPDnsServer
    | TailscaleDnsServer
    | OpenConnectDnsServer
    | OpenVpnDnsServer
    | ResolvedDnsServer
)
