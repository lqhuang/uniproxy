from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Literal, NewType, assert_never

from attrs import define, field

from uniproxy.utils import maybe_to_tag

from .base import AbstractSingBox, BaseDnsServer, BaseRuleSet
from .http_clients import HttpClientTag, maybe_from_http_client_or_tagstr
from .outbounds import OutboundTag, maybe_from_outbound_or_tagstr
from .shared.common import DomainResolver
from .shared.headless import HeadlessRuleT

if TYPE_CHECKING:
    from .route_rules import RouteAction

RuleSetTag = NewType("RuleSetTag", str)


def from_ruleset_or_tagstr(x: RuleSet | str) -> RuleSetTag:
    match x:
        case BaseRuleSet() as rs:
            return RuleSetTag(rs.to_tag)
        case str():
            return RuleSetTag(x)
        case _:
            assert_never(x)


def maybe_map_from_ruleset_or_tagstr(
    xs: Sequence[RuleSet | str] | None,
) -> Sequence[RuleSetTag] | None:
    if xs is None:
        return None
    elif isinstance(xs, Sequence) and not isinstance(xs, str):
        return tuple(from_ruleset_or_tagstr(i) for i in xs)
    elif isinstance(xs, str):
        raise TypeError(
            "Expected a sequence of RuleSet or str, got a str instance instead."
        )
    else:
        assert_never(xs)


@define(hash=True)
class InlineRuleSet(BaseRuleSet):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/rule-set/#inline-fields
    """

    rules: Sequence[HeadlessRuleT]
    """List of Headless Rule."""

    type: Literal["inline"] = "inline"


@define(hash=True)
class LocalRuleSet(BaseRuleSet):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/rule-set/#local-fields
    """

    path: str
    """File path of rule-set."""

    format: Literal["binary", "source"]
    """Format of rule-set file, `source` or `binary`."""

    type: Literal["local"] = "local"

    def __attrs_post_init__(self) -> None:
        if self.format == "source" and not self.path.endswith("json"):
            raise ValueError(
                f"Invalid path for rule-set: {self.path}. Must end with '.json' for source format."
            )
        if self.format == "binary" and not self.path.endswith("srs"):
            raise ValueError(
                f"Invalid path for rule-set: {self.path}. Must end with '.srs' for binary format."
            )


@define(hash=True)
class RemoteRuleSet(BaseRuleSet):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/rule-set/#remote-fields
    """

    url: str
    """Download URL of rule-set."""

    format: Literal["binary", "source"] | None = None
    """Format of rule-set file, `source` or `binary`."""

    initial_path: str | None = None
    """File path of the initial rule-set content."""

    update_interval: str | None = None
    """Update interval of rule-set."""

    http_client: HttpClientTag | None = field(
        default=None, converter=maybe_from_http_client_or_tagstr
    )
    """HTTP Client for downloading rule-set."""

    # download_detour: BaseOutbound | str | None = field(
    #     default=None, converter=maybe_to_str
    # )
    # """
    # Tag of the outbound to download rule-set.

    # > Deprecated in sing-box 1.14.0
    # >
    # > `download_detour` is deprecated in sing-box 1.14.0 and will be removed in
    # > sing-box 1.16.0, use `http_client` instead.
    # """

    type: Literal["remote"] = "remote"

    def __attrs_post_init__(self) -> None:
        if self.format is None and self.url.endswith("json"):
            self.format = "source"
        elif self.format == "source" and not self.url.endswith("json"):
            raise ValueError(
                f"Invalid url for rule-set: {self.url}. Must end with '.json' for source format."
            )

        if self.format is None and self.url.endswith("srs"):
            self.format = "binary"
        elif self.format == "binary" and not self.url.endswith("srs"):
            raise ValueError(
                f"Invalid url for rule-set: {self.url}. Must end with '.srs' for binary format."
            )


type RuleSet = InlineRuleSet | LocalRuleSet | RemoteRuleSet


@define
class Route(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/route/
    """

    rules: Sequence[RouteAction] | None = None
    """List of [[Rule]]"""

    rule_set: Sequence[RuleSet] | None = None
    """List of [[rule-set]]"""

    final: OutboundTag | None = field(
        default=None, converter=maybe_from_outbound_or_tagstr
    )
    """Default outbound tag. the first outbound will be used if empty."""

    auto_detect_interface: bool | None = None
    """
    > [!WARN] Only supported on Linux, Windows and macOS.

    Bind outbound connections to the default NIC by default to prevent routing loops under tun.

    Takes no effect if `outbound.bind_interface` is set.
    """

    override_android_vpn: bool | None = None
    """
    > [!WARN] Only supported on Android.

    Accept Android VPN as upstream NIC when `auto_detect_interface` enabled.
    """

    default_interface: str | None = None
    """
    > [!WARN] Only supported on Linux, Windows and macOS.

    Bind outbound connections to the specified NIC by default to prevent routing loops under tun.

    Takes no effect if `auto_detect_interface` is set.
    """

    # FIXME: Add platform-specific features flag (only supported on Linux)
    default_mark: int | None = None
    """
    > [!WARN] Only supported on Linux.

    Set routing mark by default.

    Takes no effect if `outbound.routing_mark` is set.
    """

    default_http_client: HttpClientTag | None = field(
        default=None, converter=maybe_from_http_client_or_tagstr
    )
    """
    Tag of the default HTTP Client used by remote rule-sets.

    If empty and `http_clients` is defined, the first HTTP client is used.
    """

    default_domain_resolver: BaseDnsServer | DomainResolver | str | None = field(
        default=None, converter=maybe_to_tag
    )
    """Tag of target DNS server."""

    find_process: bool | None = None
    """
    Enable process search for logging when no `process_name`, `process_path`, `package_name`, `user` or `user_id` rules exist.
    """

    find_neighbor: bool | None = None
    """
    Enable neighbor resolution for logging when no `source_mac_address` or `source_hostname` rules exist.
    """

    dhcp_lease_files: str | Sequence[str] | None = None
    """Custom DHCP lease file paths for hostname and MAC address resolution."""

    default_network_strategy: Literal["default", "hybrid", "fallback"] | None = None
    """
    See [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#network_strategy) for details.
    """

    default_network_type: str | Sequence[str] | None = None
    """
    See [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#network_type) for details.
    """

    default_fallback_network_type: str | Sequence[str] | None = None
    """
    See [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#fallback_network_type) for details.
    """

    default_fallback_delay: str | None = None
    """
    See [Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/#fallback_delay) for details.
    """
