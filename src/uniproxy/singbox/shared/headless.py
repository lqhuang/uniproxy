from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from attrs import define

from uniproxy.singbox.base import AbstractSingBox

from ..typing import NetworkConn, NetworkProtocol


@define(slots=False)
class HeadlessRuleMixin:
    query_type: Sequence[Literal["A", "AAAA", "CNAME", "DNSKEY"] | str | int] | None = (
        None
    )
    """
    https://en.wikipedia.org/wiki/List_of_DNS_record_types
    """

    # ip_version: Literal[4, 6] | None = None
    # auth_user: str | Sequence[str] | None = None
    # protocol: SniffProtocol | Sequence[SniffProtocol] | None = None
    # client: str | Sequence[str] | None = None

    network: NetworkProtocol | Sequence[NetworkProtocol] | None = None
    """`tcp` or `udp`."""

    domain: str | Sequence[str] | None = None
    """Match full domain."""

    domain_suffix: str | Sequence[str] | None = None
    """Match domain suffix."""

    domain_keyword: str | Sequence[str] | None = None
    """Match domain using keyword."""

    domain_regex: str | Sequence[str] | None = None
    """Match domain using regular expression."""

    ip_cidr: str | Sequence[str] | None = None
    """
    `ip_cidr` is an alias for `source_ip_cidr` when `rule_set_ipcidr_match_source` enabled in route/DNS rules.
    """

    # ip_is_private: bool | None = None

    source_ip_cidr: Sequence[str] | None = None
    """Match source IP CIDR."""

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

    # user: str | Sequence[str] | None = None
    # user_id: int | Sequence[int] | None = None

    network_type: NetworkConn | Sequence[NetworkConn] | None = None
    """Match network type."""

    network_is_expensive: bool | None = None
    """
    Match if network is considered Metered (on Android) or considered expensive, such as Cellular or a Personal Hotspot (on Apple platforms).
    """

    network_is_constrained: bool | None = None
    """Match if network is in Low Data Mode."""

    # interface_address: None = None

    network_interface_address: dict[str, str | Sequence[str]] | None = None
    """Matches network interface (same values as `network_type`) address."""

    default_interface_address: str | Sequence[str] | None = None
    """Match default interface address."""

    wifi_ssid: str | Sequence[str] | None = None
    """Match WiFi SSID."""

    wifi_bssid: str | Sequence[str] | None = None
    """Match WiFi BSSID."""

    invert: bool | None = None
    """Invert match result."""


@define(slots=False)
class BaseHeadlessRule(AbstractSingBox): ...


@define()
class HeadlessRule(HeadlessRuleMixin, BaseHeadlessRule):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/rule-set/headless-rule/
    """


@define()
class LogicalHeadlessRule(BaseHeadlessRule):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/rule-set/headless-rule/
    """

    mode: Literal["and", "or"]
    """`and` or `or`."""

    rules: Sequence[HeadlessRule]
    """Included rules."""

    type: Literal["logical"] = "logical"
    """`logical`."""


type HeadlessRuleT = HeadlessRule | LogicalHeadlessRule
