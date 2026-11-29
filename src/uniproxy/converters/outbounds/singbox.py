from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, TypeGuard, cast

from uniproxy.converters.tls.singbox import outbound_tls_from_uniproxy
from uniproxy.singbox.outbounds import (
    AnyTLSOutbound,
    GroupOutbound,
    HttpOutbound,
    NaiveOutbound,
    Outbound,
    ProtocolOutbound,
    SelectorOutbound,
    ShadowsocksOutbound,
    TrojanOutbound,
    UrlTestOutbound,
    VmessOutbound,
)
from uniproxy.singbox.shared import OutboundTLS
from uniproxy.uniproxy.protocols import (
    AnyTLSProtocol,
    HttpProtocol,
    NaiveProtocol,
    ShadowsocksObfsPlugin,
    ShadowsocksProtocol,
    TrojanProtocol,
    UniproxyProtocol,
    VmessProtocol,
)
from uniproxy.uniproxy.proxy_groups import FallBackGroup as UniproxyFallBackGroup
from uniproxy.uniproxy.proxy_groups import LoadBalanceGroup as UniproxyLoadBalanceGroup
from uniproxy.uniproxy.proxy_groups import SelectGroup as UniproxySelectGroup
from uniproxy.uniproxy.proxy_groups import UniproxyProxyGroup
from uniproxy.uniproxy.proxy_groups import UrlTestGroup as UniproxyUrlTestGroup
from uniproxy.uniproxy.typing import GroupType, ProtocolType
from uniproxy.utils import flatmap_to_str


# pyrefly: ignore [implicit-any-parameter]
def http_outbound_from_uniproxy(protocol: HttpProtocol, **kwargs) -> HttpOutbound:

    if protocol.type == "https":
        if protocol.tls is None:
            tls = OutboundTLS(enabled=True)
        else:
            tls = outbound_tls_from_uniproxy(protocol.tls)
    else:
        tls = None

    return HttpOutbound(
        tag=protocol.name,
        server=str(protocol.server),
        server_port=protocol.port,
        username=protocol.username,
        password=protocol.password,
        tls=tls,
        **kwargs,
    )


def shadowsocks_outbound_from_uniproxy(
    protocol: ShadowsocksProtocol,
    # pyrefly: ignore [implicit-any-parameter]
    **kwargs,
) -> ShadowsocksOutbound:
    if protocol.plugin is not None:
        if protocol.plugin.command in {"obfs-local", "obfs"}:
            p = cast(ShadowsocksObfsPlugin, protocol.plugin)
            plugin = "obfs-local"
            plugin_opts = f"obfs={p.obfs};obfs-host={p.obfs_host}"
        elif protocol.plugin.command == "v2ray-plugin":
            raise NotImplementedError("v2ray-plugin plugin is not implemented yet")
        else:
            raise NotImplementedError(
                f"Plugin {protocol.plugin.command} for SingBox Shadowsocks protocol is not supported yet for now"
            )
    else:
        plugin = None
        plugin_opts = None

    return ShadowsocksOutbound(
        tag=protocol.name,
        server=str(protocol.server),
        server_port=protocol.port,
        method=protocol.method,
        password=protocol.password,
        network=None if protocol.network == "tcp_and_udp" else protocol.network,
        plugin=plugin,
        plugin_opts=plugin_opts,
        **kwargs,
    )


# pyrefly: ignore [implicit-any-parameter]
def vmess_outbound_from_uniproxy(protocol: VmessProtocol, **kwargs) -> VmessOutbound:
    # transport_mapping = {
    #     "ws": "ws",
    #     "h2": "h2",
    #     "quic": "quic",
    #     "httpupgrade": NotImplementedError("httpupgrade"),
    # }
    if protocol.transport is not None:
        # transport = transport_mapping[protocol.transport]
        raise NotImplementedError(
            f"unsupported transport type {protocol.transport.type} for now"
        )

    return VmessOutbound(
        tag=protocol.name,
        server=str(protocol.server),
        server_port=protocol.port,
        uuid=protocol.uuid,
        security=protocol.security,
        alter_id=protocol.alter_id,
        network=None if protocol.network == "tcp_and_udp" else protocol.network,
        tls=(
            None if protocol.tls is None else outbound_tls_from_uniproxy(protocol.tls)
        ),
        **kwargs,
    )


# pyrefly: ignore [implicit-any-parameter]
def trojan_outbound_from_uniproxy(protocol: TrojanProtocol, **kwargs) -> TrojanOutbound:
    return TrojanOutbound(
        tag=protocol.name,
        server=str(protocol.server),
        server_port=protocol.port,
        password=protocol.password,
        # network=None if protocol.network == "tcp_and_udp" else protocol.network,
        tls=(
            None if protocol.tls is None else outbound_tls_from_uniproxy(protocol.tls)
        ),
        **kwargs,
    )


# pyrefly: ignore [implicit-any-parameter]
def naive_outbound_from_uniproxy(protocol: NaiveProtocol, **kwargs) -> NaiveOutbound:
    if protocol.tls is None:
        tls = OutboundTLS(enabled=True)
    else:
        tls = outbound_tls_from_uniproxy(protocol.tls)

    return NaiveOutbound(
        tag=protocol.name,
        server=str(protocol.server),
        server_port=protocol.port,
        username=protocol.username,
        password=protocol.password,
        quic=protocol.quic,
        quic_congestion_control=protocol.quic_congestion_control,
        tls=tls,
        extra_headers=protocol.extra_headers,
        **kwargs,
    )


# pyrefly: ignore [implicit-any-parameter]
def anytls_outbound_from_uniproxy(protocol: AnyTLSProtocol, **kwargs) -> AnyTLSOutbound:
    if protocol.tls is None:
        tls = OutboundTLS(enabled=True)
    else:
        tls = outbound_tls_from_uniproxy(protocol.tls)

    return AnyTLSOutbound(
        tag=protocol.name,
        server=str(protocol.server),
        server_port=protocol.port,
        password=protocol.password,
        tls=tls,
        **kwargs,
    )


def selector_outbound_from_uniproxy(
    protocol: UniproxySelectGroup | UniproxyFallBackGroup,
    # pyrefly: ignore [implicit-any-parameter]
    **kwargs,
) -> SelectorOutbound:
    return SelectorOutbound(
        tag=protocol.name,
        outbounds=(
            *flatmap_to_str(protocol.proxies),
            *flatmap_to_str(protocol.providers),
        ),
        interrupt_exist_connections=False,
    )


def url_test_outbound_from_uniproxy(
    protocol: UniproxyUrlTestGroup | UniproxyLoadBalanceGroup,
    # pyrefly: ignore [implicit-any-parameter]
    **kwargs,
) -> UrlTestOutbound:
    match protocol:
        case UniproxyUrlTestGroup():
            tolerance = protocol.tolerance
        case UniproxyLoadBalanceGroup():
            tolerance = None
        case _:
            raise ValueError(
                f"Unsupported or not implemented proxy group type {protocol.type}"
            )

    return UrlTestOutbound(
        tag=protocol.name,
        outbounds=(
            *flatmap_to_str(protocol.proxies),
            *flatmap_to_str(protocol.providers),
        ),
        url=protocol.url,
        interval=f"{protocol.interval}s" if protocol.interval else None,
        tolerance=tolerance,
        interrupt_exist_connections=False,
    )


_SINGBOX_REGISTERED_PROTOCOLS: Mapping[
    ProtocolType, Callable[..., ProtocolOutbound]
] = {
    "http": http_outbound_from_uniproxy,
    "https": http_outbound_from_uniproxy,
    "shadowsocks": shadowsocks_outbound_from_uniproxy,
    "vmess": vmess_outbound_from_uniproxy,
    "trojan": trojan_outbound_from_uniproxy,
    "anytls": anytls_outbound_from_uniproxy,
    "naive": naive_outbound_from_uniproxy,
}
_SINGBOX_REGISTERED_PROXY_GROUPS: Mapping[GroupType, Callable[..., GroupOutbound]] = {
    "select": selector_outbound_from_uniproxy,
    "fallback": selector_outbound_from_uniproxy,
    "url-test": url_test_outbound_from_uniproxy,
    "load-balance": url_test_outbound_from_uniproxy,
}


def is_valid_protocol(proxy: Any) -> TypeGuard[UniproxyProtocol]:
    """
    Check if the protocol type is valid for SingBox.
    """

    return hasattr(proxy, "type") and proxy.type in _SINGBOX_REGISTERED_PROTOCOLS


def is_valid_protocol_group(proxy: Any) -> TypeGuard[UniproxyProxyGroup]:
    """
    Check if the protocol type is valid for SingBox.
    """

    return hasattr(proxy, "type") and proxy.type in _SINGBOX_REGISTERED_PROXY_GROUPS


def _make_protocol_outbound_from_uniproxy(
    protocol: UniproxyProtocol,
    # pyrefly: ignore [implicit-any-parameter]
    **kwargs,
) -> ProtocolOutbound:
    if is_valid_protocol(protocol):
        return _SINGBOX_REGISTERED_PROTOCOLS[protocol.type](protocol, **kwargs)
    else:
        raise ValueError(
            f"Unsupported or not implemented protocol type {protocol.type}"
        )


def _make_group_outbound_from_uniproxy(
    protocol: UniproxyProxyGroup,
    # pyrefly: ignore [implicit-any-parameter]
    **kwargs,
) -> Outbound:
    if protocol.type in _SINGBOX_REGISTERED_PROXY_GROUPS:
        return _SINGBOX_REGISTERED_PROXY_GROUPS[protocol.type](protocol, **kwargs)
    else:
        raise ValueError(
            f"Unsupported or not implemented protocol type {protocol.type}"
        )


def make_outbound_from_uniproxy(
    protocol: UniproxyProtocol | UniproxyProxyGroup,
    # pyrefly: ignore [implicit-any-parameter]
    **kwargs,
) -> Outbound:
    if is_valid_protocol(protocol):
        return _make_protocol_outbound_from_uniproxy(protocol, **kwargs)
    elif is_valid_protocol_group(protocol):
        return _make_group_outbound_from_uniproxy(protocol, **kwargs)
    else:
        raise ValueError(
            f"Unsupported or not implemented protocol type {protocol.type}"
        )
