from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Literal, override
from uniproxy.typing import NetworkCIDR

from attrs import define, field

from uniproxy.versions import version_info

from .base import BaseDnsAction
from .dns import from_dns_server_or_tagstr
from .inbounds import InboundTag, maybe_map_from_inbound_or_tagstr
from .route import maybe_map_from_ruleset_or_tagstr
from .typing import NetworkConn, NetworkProtocol, SniffProtocol

if TYPE_CHECKING:
    from .dns import DnsServerTag
    from .route import RuleSetTag


type DnsActionType = Literal[
    "route", "evaluate", "respond", "route-options", "reject", "predefined"
]
type DnsPreferredBy = Literal["hosts", "local", "mdns", "tailscale", "resolved"]

type DnsRcode = Literal[
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"
]


@define(slots=False)
class _DnsRulesMixin:
    inbound: Sequence[InboundTag] | None = field(
        default=None, converter=maybe_map_from_inbound_or_tagstr
    )
    """
    Tags of Inbound
    """

    ip_version: Literal[4, 6] | None = None
    """Match IPv4 or IPv6 queries and internal DNS lookups."""

    query_type: Sequence[Literal["A", "AAAA", "CNAME", "DNSKEY"] | str | int] | None = (
        None
    )
    """
    https://en.wikipedia.org/wiki/List_of_DNS_record_types
    """

    query_client_subnet: str | Sequence[str] | None = None
    """Match the `edns0-subnet` OPT extra record (EDNS Client Subnet) in the query."""

    query_dnssec: bool | None = None
    """Match queries with the DNSSEC OK (`DO`) bit set."""

    network: NetworkProtocol | None = None
    """`tcp` or `udp`."""

    auth_user: str | Sequence[str] | None = None
    """
    Username, see each inbound for details.
    """

    protocol: SniffProtocol | Sequence[SniffProtocol] | None = None
    """
    Sniffed protocol, see Sniff for details.
    """

    domain: str | Sequence[str] | None = None
    """Match full domain."""
    domain_suffix: str | Sequence[str] | None = None
    """Match domain suffix."""
    domain_keyword: str | Sequence[str] | None = None
    """Match domain using keyword."""
    domain_regex: str | Sequence[str] | None = None
    """Match domain using regular expression."""

    source_ip_cidr: Sequence[NetworkCIDR] | None = None
    """Match source IP CIDR."""
    source_ip_is_private: bool | None = None
    """Match non-public source IP."""
    source_port: int | Sequence[int] | None = None
    """Match source port."""
    source_port_range: Sequence[str] | None = None
    """Match source port range."""
    port: Sequence[int] | None = None
    """Match port."""
    port_range: Sequence[str] | None = None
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
    default_interface_address: str | Sequence[str] | None = None
    """Match default interface address."""
    dns_server_address: Mapping[str, str | Sequence[str]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Match specified DNS servers' server addresses."""
    dns_search_domain: Mapping[str, str | Sequence[str]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Match specified DNS servers' search domains."""

    source_mac_address: str | Sequence[str] | None = None
    """Match source device MAC address."""
    source_hostname: str | Sequence[str] | None = None
    """Match source device hostname from DHCP leases."""

    preferred_by: DnsPreferredBy | Sequence[DnsPreferredBy] | None = None
    """Match domains preferred by the specified DNS transports."""

    wifi_ssid: str | Sequence[str] | None = None
    """Match WiFi SSID."""
    wifi_bssid: str | Sequence[str] | None = None
    """Match WiFi BSSID."""

    rule_set: Sequence[RuleSetTag] | None = field(
        default=None, converter=maybe_map_from_ruleset_or_tagstr
    )
    """Match [rule-set](https://sing-box.sagernet.org/configuration/route/#rule_set)."""
    rule_set_ip_cidr_match_source: bool | None = None
    """Make `ip_cidr` rule items in rule-sets match the source IP."""

    ip_accept_any: bool | None = None
    """Match when the DNS query response contains at least one address."""

    match_response: bool | str | None = None
    """
    Enable response-based matching. When enabled, this rule matches against the evaluated response (set by a preceding [`evaluate`](https://sing-box.sagernet.org/configuration/dns/rule_action/#evaluate) action) instead of only matching the original query.
    """

    response_rcode: int | str | None = None
    """Match DNS response code."""
    response_answer: str | Sequence[str] | None = None
    """Match DNS answer records."""
    response_ns: str | Sequence[str] | None = None
    """Match DNS name server records."""
    response_extra: str | Sequence[str] | None = None
    """Match DNS extra records."""
    ip_cidr: str | Sequence[str] | None = None
    """Match IP CIDR with query response."""
    ip_is_private: bool | None = None
    """Match private IP with query response."""

    invert: bool | None = None
    """Invert match result."""

    # type: Literal["default", "logical"] | None = None
    # """Match directly with `default` or combine nested rules with `logical`."""
    # mode: Literal["and", "or"] | None = None
    # """`and` or `or`."""
    # rules: Sequence[DnsCondition] | None = None
    # """Included rules."""
    # clash_mode: str | None = None
    # """Match Clash mode."""

    def __attrs_post_init__(self) -> None:
        if not self.match_response and (self.ip_cidr or self.ip_is_private):
            raise ValueError(
                "DNS address filters require match_response; legacy address filtering is not modeled"
            )


# @define(slots=False)
# class DnsCondition(_DnsRulesMixin):
#     """
#     A nested DNS rule has conditions but no action.

#     References:

#     1. https://sing-box.sagernet.org/configuration/dns/rule/#logical-fields
#     """


@define(slots=False)
class _ServerMixin:
    server: DnsServerTag = field(converter=from_dns_server_or_tagstr)
    """Tag of target server."""


@define(slots=False)
class _RaceableMixin:
    """
    Only available with `route`, `respond`, `reject` and `predefined` actions.

    Requires `match_response` (for logical rules, in sub-rules).

    Conflict with `speculative`.
    """

    race: bool | None = None


@define(slots=False)
class _SpeculativeMixin:
    speculative: bool | None = None


@define(slots=False)
class _RouteOptionsMixin:
    disable_cache: bool | None = None
    """
    Disable cache and save cache in this query.
    """

    disable_optimistic_cache: bool | None = None
    """
    Disable optimistic DNS caching in this query.
    """

    rewrite_ttl: int | None = None
    """Rewrite TTL in DNS responses."""

    timeout: str | None = None
    """Override the DNS query timeout for matched queries."""

    client_subnet: str | None = None
    """
    Append a `edns0-subnet` OPT extra record with the specified IP address to every query by default.

    If value is an IP address instead of prefix, `/32` or `/128` will be appended automatically.

    Will override `dns.client_subnet`.
    """

    remove_client_subnet: bool | None = None
    """
    Remove the `edns0-subnet` OPT extra record from the query, and suppress `dns.client_subnet`.
    """

    def __attrs_post_init__(self) -> None:
        if self.client_subnet and self.remove_client_subnet:
            raise ValueError(
                "Cannot enable both 'client_subnet' and 'remove_client_subnet'."
            )


@define()
class DnsRouteAction(
    _SpeculativeMixin,
    _RaceableMixin,
    _RouteOptionsMixin,
    _DnsRulesMixin,
    _ServerMixin,
    BaseDnsAction,
):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/rule_action/#route
    """

    action: Literal["route"] | None = "route"

    @override
    def __attrs_post_init__(self) -> None:
        super().__attrs_post_init__()

        if not self.match_response and self.race:
            raise ValueError("Cannot enable 'race' without 'match_response'.")

        if self.race and self.speculative:
            raise ValueError("Cannot enable both 'race' and 'speculative'.")


@define(slots=False)
class _EvaluateMixin:
    tag: str | None = None
    """Tag of the evaluated response."""


@define
class DnsEvaluateAction(
    _DnsRulesMixin,
    _RouteOptionsMixin,
    _SpeculativeMixin,
    _EvaluateMixin,
    _ServerMixin,
    BaseDnsAction,
):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/rule_action/#evaluate
    """

    action: Literal["evaluate"] = "evaluate"


@define
class DnsRespondAction(_RaceableMixin, BaseDnsAction):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/rule_action/#respond
    """

    action: Literal["respond"] = "respond"


@define
class DnsRouteOptionsAction(_DnsRulesMixin, _RouteOptionsMixin, BaseDnsAction):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/rule_action/#route-options
    """

    action: Literal["route-options"] = "route-options"


@define(slots=False)
class _RejectAction:
    method: Literal["default", "drop"] | None = None
    """`default` will be used by default."""

    no_drop: bool | None = None
    """
    If not enabled, `method` will be temporarily overwritten to `drop` after 50 triggers in 30s.
    """


@define
class DnsRejectAction(_RaceableMixin, _DnsRulesMixin, _RejectAction, BaseDnsAction):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/rule_action/#reject
    """

    action: Literal["reject"] = "reject"


@define(slots=False)
class _PredefinedAction:
    rcode: DnsRcode | int | None = None
    """The response code."""

    answer: Sequence[str] | None = None
    """
    localhost. IN A 127.0.0.1
    localhost. IN AAAA ::1
    """

    ns: Sequence[str] | None = None
    """List of text DNS record to respond as name servers."""

    extra: Sequence[str] | None = None
    """List of text DNS record to respond as extra records."""


@define
class DnsPredefinedAction(
    _RaceableMixin, _DnsRulesMixin, _PredefinedAction, BaseDnsAction
):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/dns/rule_action/#predefined
    """

    action: Literal["predefined"] = "predefined"


type DnsAction = (
    DnsRouteAction
    | DnsEvaluateAction
    | DnsRouteOptionsAction
    | DnsRejectAction
    | DnsRespondAction
    | DnsPredefinedAction
)
