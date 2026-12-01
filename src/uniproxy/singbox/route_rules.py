from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Literal

from attrs import define, field

from uniproxy.versions import version_info

from .base import BaseRouteAction
from .dns import DnsServerTag, DnsStrategy, maybe_from_dns_server_or_tagstr
from .inbounds import InboundTag, maybe_map_from_inbound_or_tagstr
from .outbounds import OutboundTag, from_outbound_or_tagstr
from .route import maybe_map_from_ruleset_or_tagstr
from .typing import NetworkConn, NetworkProtocol, SniffProtocol

if TYPE_CHECKING:
    from .route import RuleSetTag

#
# Route Action Types
#

type RoutePreferredBy = Literal["tailscale", "wireguard", "bridge"]
type RouteDnsType = Literal[
    "local", "dhcp", "resolved", "tailscale", "openvpn", "openconnect"
]

type _FinalActionType = Literal["route", "bypass", "reject", "hijack-dns"]
type _NonFinalActionType = Literal["route-options", "sniff", "resolve"]
type RouteActionType = _FinalActionType | _NonFinalActionType


class BaseFinalAction(BaseRouteAction): ...


class BaseNonFinalAction(BaseRouteAction): ...


@define(slots=False)
class RouteRulesMixin:
    clash_mode: str | None = None
    """Match Clash mode."""

    inbound: Sequence[InboundTag] | None = field(
        default=None, converter=maybe_map_from_inbound_or_tagstr
    )
    """Tags of [Inbound](https://sing-box.sagernet.org/configuration/inbound/)."""

    ip_version: Literal[4, 6] | None = None
    """4 or 6."""

    auth_user: str | Sequence[str] | None = None
    """Username, see each inbound for details."""

    protocol: SniffProtocol | Sequence[SniffProtocol] | None = None
    """
    Sniffed protocol, see [Protocol Sniff](https://sing-box.sagernet.org/configuration/route/sniff/) for details.
    """

    client: str | Sequence[str] | None = None
    """
    Sniffed client type, see [Protocol Sniff](https://sing-box.sagernet.org/configuration/route/sniff/) for details.
    """

    network: NetworkProtocol | Sequence[NetworkProtocol] | None = None
    """Match TCP, UDP, or ICMP echo traffic."""

    domain: str | Sequence[str] | None = None
    """Match full domain."""

    domain_suffix: str | Sequence[str] | None = None
    """Match domain suffix."""

    domain_keyword: str | Sequence[str] | None = None
    """Match domain using keyword."""

    domain_regex: str | Sequence[str] | None = None
    """Match domain using regular expression."""

    ip_cidr: str | Sequence[str] | None = None
    """Match IP CIDR."""

    ip_is_private: bool | None = None
    """Match non-public IP."""

    source_ip_cidr: Sequence[str] | None = None
    """Match source IP CIDR."""

    source_ip_is_private: bool | None = None
    """Match non-public source IP."""

    source_port: int | Sequence[int] | None = None
    """Match source port."""

    source_port_range: str | Sequence[str] | None = None
    """Match source port range."""

    port: int | Sequence[int] | None = None
    """Match port."""

    port_range: str | Sequence[str] | None = None
    """Match port range."""

    process_name: str | Sequence[str] | None = None
    """Match process name."""

    process_path: str | Sequence[str] | None = None
    """Match process path."""

    process_path_regex: str | Sequence[str] | None = None
    """Match process path using regular expression."""

    package_name: str | Sequence[str] | None = None
    """Match android package name."""

    package_name_regex: str | Sequence[str] | None = None
    """Match android package name using regular expression."""

    user: str | Sequence[str] | None = None
    """Match user name."""

    user_id: int | Sequence[int] | None = None
    """Match user id."""

    network_type: NetworkConn | Sequence[NetworkConn] | None = None
    """Match network type."""

    network_is_expensive: bool | None = None
    """
    Match if network is considered Metered (on Android) or considered expensive, such as Cellular or a Personal Hotspot (on Apple platforms).
    """

    network_is_constrained: bool | None = None
    """Match if network is in Low Data Mode."""

    interface_address: Mapping[str, str | Sequence[str]] | None = None
    """Match interface address."""

    network_interface_address: Mapping[str, str | Sequence[str]] | None = None
    """Matches network interface (same values as `network_type`) address."""

    default_interface_address: Sequence[str] | None = None
    """Match default interface address."""

    source_mac_address: Sequence[str] | None = None
    """Match source device MAC address."""

    source_hostname: Sequence[str] | None = None
    """Match source device hostname from DHCP leases."""

    preferred_by: RoutePreferredBy | Sequence[RoutePreferredBy] | None = None
    """Match routes preferred by the specified outbound types."""

    dns_server_address: Mapping[RouteDnsType, str | Sequence[str]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """
    > Added since sing-box v1.15.0

    ```json
    {
      "dns_server_address": {
        "local": ["192.168.1.1/32"]
      }
    }
    """

    dns_search_domain: Mapping[RouteDnsType, str | Sequence[str]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """
    > Added since sing-box v1.15.0

    ```json
    {
      "dns_search_domain": {
        "tailscale": ["example.ts.net"]
      }
    }
    """

    wifi_ssid: Sequence[str] | None = None
    """Match WiFi SSID."""

    wifi_bssid: Sequence[str] | None = None
    """Match WiFi BSSID."""

    rule_set: Sequence[RuleSetTag] | None = field(
        default=None, converter=maybe_map_from_ruleset_or_tagstr
    )
    """Match [rule-set](https://sing-box.sagernet.org/configuration/route/#rule_set)."""

    rule_set_ip_cidr_match_source: bool | None = None
    """Make `ip_cidr` in rule-sets match the source IP."""

    invert: bool | None = None
    """Invert match result."""

    # type: Literal["default", "logical"] | None = None
    # """Match directly with `default` or combine nested rules with `logical`."""
    # mode: Literal["and", "or"] | None = None
    # """`and` or `or`."""
    # rules: Sequence[RouteCondition] | None = None
    # """Included rules."""

    # Deprecated
    # rule_set_ipcidr_match_source


@define(slots=False)
class RouteCondition(RouteRulesMixin):
    """
    A nested rule has conditions but no action.

    References:

    1. https://sing-box.sagernet.org/configuration/route/rule/#logical-fields
    """


@define(slots=False)
class _RouteOptions:
    override_address: str | None = None
    """Override the connection destination address."""
    override_port: int | None = None
    """Override the connection destination port."""
    network_strategy: str | None = None
    """Strategy for selecting the network interface for connections."""
    fallback_delay: int | None = None
    """
    See [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#fallback_delay) for details.
    """
    tcp_prefix: str | Sequence[int] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Prepend data to each TCP connection."""
    udp_disable_domain_unmapping: bool | None = None
    """
    If enabled, for UDP proxy requests addressed to a domain, the original packet address will be sent in the response instead of the mapped domain.
    """
    udp_connect: bool | None = None
    """
    If enabled, attempts to connect UDP connection to the destination instead of listen.
    """
    udp_timeout: str | None = None
    """Timeout for UDP connections."""
    tls_fragment: bool | None = None
    """Fragment TLS handshakes to bypass firewalls."""
    tls_fragment_fallback_delay: str | None = None
    """
    The fallback value used when TLS segmentation cannot automatically determine the wait time.
    """
    tls_record_fragment: bool | None = None
    """Fragment TLS handshake into multiple TLS records to bypass firewalls."""
    tls_spoof: str | None = None
    """
    Inject a forged TLS ClientHello carrying this SNI before the real one, to fool SNI-filtering middleboxes that permit specific hostnames.
    """
    tls_spoof_method: str | None = None
    """
    How the forged segment is rejected by the real server. See outbound TLS [`spoof_method`](https://sing-box.sagernet.org/configuration/shared/tls/#spoof_method) for the full table of accepted values and platform notes.
    """


#
# Final actions
#


@define(slots=False)
class _RouteAction:
    outbound: OutboundTag = field(converter=from_outbound_or_tagstr)
    """Tag of target outbound."""


@define
class RouteRouteAction(RouteRulesMixin, _RouteOptions, _RouteAction, BaseFinalAction):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#route
    """

    action: Literal["route"] = "route"


@define(slots=False)
class _BypassAction:
    outbound: str | None = None
    """Tag of target outbound."""


@define
class RouteBypassAction(RouteRulesMixin, _RouteOptions, _BypassAction, BaseFinalAction):
    """

    Only supported on Linux with `auto_redirect` enabled.

    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#bypass
    """

    action: Literal["bypass"] = "bypass"


@define(slots=False)
class _RejectAction:
    method: Literal["default", "drop", "reply"] | None = None
    """
    For TCP and UDP connections:

    - `default`: Reply with TCP RST for TCP connections, and ICMP port unreachable for UDP packets.
    - `drop`: Drop packets.

    For ICMP echo requests:

    - `default`: Reply with ICMP host unreachable.
    - `drop`: Drop packets.
    - `reply`: Reply with ICMP echo reply.
    """

    no_drop: bool | None = None
    """
    If not enabled, `method` will be temporarily overwritten to `drop` after 50 triggers in 30s.

    Not available when `method` is set to drop.
    """


@define
class RouteRejectAction(RouteRulesMixin, _RejectAction, BaseFinalAction):
    """
    https://sing-box.sagernet.org/configuration/route/rule_action/#reject

    ```json
    {
        "action": "reject",
        "method": "default", // default
        "no_drop": false
    }
    ```

    Action `reject` rejects connections

    The specified method is used for reject tun connections if `sniff` action has not been performed yet.

    For non-tun connections and already established connections, will just be closed.

    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#reject
    """

    action: Literal["reject"] = "reject"


@define
class RouteHijackDnsAction(BaseFinalAction):
    """
    https://sing-box.sagernet.org/configuration/route/rule_action/#hijack-dns

    ```json
    {
      "protocol": "dns",
      "action": "hijack-dns"
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#hijack-dns
    """

    protocol: Literal["dns"] = "dns"

    action: Literal["hijack-dns"] = "hijack-dns"


#
# Non-final actions
#


@define
class RouteOptionsAction(RouteRulesMixin, _RouteOptions, BaseNonFinalAction):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#route-options
    """

    action: Literal["route-options"] = "route-options"


@define
class RouteSniffAction(RouteRulesMixin, BaseNonFinalAction):
    """
    `sniff` performs protocol sniffing on connections.

    For deprecated `inbound.sniff` options, it is considered to `sniff()` performed before routing.

    Example

    ```json
    {
      "action": "sniff",
      "sniffer": [],
      "timeout": ""
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#sniff
    """

    sniffer: Sequence[SniffProtocol] | None = None
    """
    Enabled sniffers.

    All sniffers enabled by default.

    Available protocol values an be found on in [[Protocol Sniff]]
    """

    timeout: str | None = None
    """
    Timeout for sniffing.

    `300ms` is used by default.
    """

    action: Literal["sniff"] = "sniff"


@define(slots=False)
class _ResolveAction:
    server: DnsServerTag | None = field(
        default=None, converter=maybe_from_dns_server_or_tagstr
    )
    """Specifies DNS server tag to use instead of selecting through DNS routing."""

    strategy: DnsStrategy | None = None
    """
    DNS resolution strategy, available values are: `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.
    """

    disable_cache: bool | None = None
    """Disable cache and save cache in this query."""

    disable_optimistic_cache: bool | None = None
    """Disable optimistic DNS caching in this query."""

    rewrite_ttl: int | None = None
    """Rewrite TTL in DNS responses."""

    timeout: str | None = None
    """Override the DNS query timeout for this lookup."""

    client_subnet: str | None = None
    """
    Append a `edns0-subnet` OPT extra record with the specified IP prefix to every query by default.
    """


@define
class RouteResolveAction(RouteRulesMixin, _ResolveAction, BaseNonFinalAction):
    """
    Resolve action resolves request destination from domain to IP addresses.

    Structure:

    ```json
    {
        "action": "resolve",
        "server": "",
        "strategy": "",
        "disable_cache": false,
        "disable_optimistic_cache": false,
        "rewrite_ttl": null,
        "timeout": "",
        "client_subnet": null
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/route/rule_action/#resolve
    """

    action: Literal["resolve"] = "resolve"


type RouteAction = (
    # RouteLogicalRouteAction
    RouteRouteAction
    | RouteOptionsAction
    | RouteBypassAction
    | RouteRejectAction
    | RouteHijackDnsAction
    | RouteSniffAction
    | RouteResolveAction
)
