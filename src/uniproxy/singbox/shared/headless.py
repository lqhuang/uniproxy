from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from attrs import define, field

from uniproxy.utils import maybe_map_to_tag, to_tag

from ..typing import Network, NetworkConn, SniffProtocol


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

    network: Network | Sequence[Network] | None = None
    domain: str | Sequence[str] | None = None
    domain_suffix: str | Sequence[str] | None = None
    domain_keyword: str | Sequence[str] | None = None
    domain_regex: str | Sequence[str] | None = None

    ip_cidr: str | Sequence[str] | None = None
    # ip_is_private: bool | None = None
    source_ip_cidr: Sequence[str] | None = None
    source_ip_is_private: bool | None = None
    source_port: int | Sequence[int] | None = None
    source_port_range: str | Sequence[str] | None = None
    port: int | Sequence[int] | None = None
    port_range: str | Sequence[str] | None = None

    process_name: str | Sequence[str] | None = None
    process_path: str | Sequence[str] | None = None
    process_path_regex: str | Sequence[str] | None = None
    package_name: str | Sequence[str] | None = None
    package_name_regex: str | Sequence[str] | None = None

    # user: str | Sequence[str] | None = None
    # user_id: int | Sequence[int] | None = None

    network_type: NetworkConn | Sequence[NetworkConn] | None = None
    network_is_expensive: bool | None = None
    network_is_constrained: bool | None = None
    # interface_address: None = None
    # network_interface_address: None = None
    # default_interface_address: None = None

    wifi_ssid: str | Sequence[str] | None = None
    wifi_bssid: str | Sequence[str] | None = None

    invert: bool | None = None


@define()
class HeadlessRule(HeadlessRuleMixin):
    pass
