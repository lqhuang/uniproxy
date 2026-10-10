from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeGuard

from uniproxy.singbox.outbounds import *
from uniproxy.singbox.outbounds import GroupOutbound, Outbound, ProtocolOutbound
from uniproxy.uniproxy.protocols import UniproxyProtocol
from uniproxy.uniproxy.proxy_groups import UniproxyProxyGroup
from uniproxy.uniproxy.typing import GroupType, ProtocolType

_SINGBOX_REGISTERED_PROTOCOLS: Mapping[ProtocolType, type[ProtocolOutbound]] = {
    # "direct": DirectOutbound,
    # "block": BlockOutbound,
    # "dns": DnsOutbound,
    "http": HttpOutbound,
    "https": HttpOutbound,
    "shadowsocks": ShadowsocksOutbound,
    "vmess": VmessOutbound,
    "trojan": TrojanOutbound,
    "anytls": AnyTLSOutbound,
    "naive": NaiveOutbound,
}
_SINGBOX_REGISTERED_PROXY_GROUPS: Mapping[GroupType, type[GroupOutbound]] = {
    "select": SelectorOutbound,
    "fallback": SelectorOutbound,
    "url-test": UrlTestOutbound,
    "load-balance": UrlTestOutbound,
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
        # FIXME: type violation
        # pyrefly: ignore [missing-attribute]
        return _SINGBOX_REGISTERED_PROTOCOLS[protocol.type].from_uniproxy(
            protocol, **kwargs
        )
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
        return _SINGBOX_REGISTERED_PROXY_GROUPS[protocol.type].from_uniproxy(
            # pyrefly: ignore [bad-argument-type]
            protocol,
            **kwargs,
        )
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
