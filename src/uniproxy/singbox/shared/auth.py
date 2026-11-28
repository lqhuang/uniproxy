from __future__ import annotations

from typing import Literal, TypedDict


class User(TypedDict):
    """
    Used for protocols like Shadowsocks, Vmess, Trojan, etc.

    1. https://sing-box.sagernet.org/configuration/inbound/shadowsocks/
    2. https://sing-box.sagernet.org/configuration/inbound/shadowtls/#users
    3. https://sing-box.sagernet.org/configuration/inbound/trojan/#users
    """

    name: str

    password: str


class ProxyUser(TypedDict):
    """
    A generic proxy user with username and password.

    Used for protocols like HTTP, SOCKS5, etc.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/mixed/#users
    2. https://sing-box.sagernet.org/configuration/inbound/http/#users
    3. https://sing-box.sagernet.org/configuration/inbound/socks/#users
    """

    username: str
    """Username for proxy authentication."""

    password: str
    """Password for proxy authentication."""


class TuicUser(TypedDict):
    uuid: str
    """TUIC user uuid"""

    name: str | None
    """TUIC user name"""

    password: str | None
    """TUIC user password"""


class SnellUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/snell/#users
    """

    name: str
    """Name identifying the authenticated Snell user."""

    userkey: str
    """Per-user authentication key for Snell."""


class TailcatUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tailcat/#users
    """

    public_key: str
    """Client public key."""

    name: str | None
    """Name identifying the Tailcat peer."""


class HysteriaUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria/#users
    """

    name: str
    """Name identifying the authenticated Hysteria user."""

    auth: str
    """Authentication password, in base64."""

    auth_str: str
    """Authentication password."""


class HysteriaRealmUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/service/hysteria-realm/#users
    """

    name: str
    """Username, used in logs and as the quota key."""

    token: str
    """
    Bearer token presented by Hysteria2 inbounds and outbounds via `Authorization: Bearer <token>`.
    """

    max_realms: int | None
    """Maximum number of realm slots this user may hold concurrently."""


class Hysteria2User(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#users
    """

    name: str
    """Name identifying the authenticated Hysteria2 user."""

    password: str
    """Authentication password."""


class VlessUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/vless/#users
    """

    uuid: str
    """Vless user id."""

    flow: Literal["xtls-rprx-vision"] | None
    """Vless Sub-protocol."""

    name: str | None
    """Name identifying the authenticated Vless user."""


class VMessUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/vmess/#users
    """

    name: str
    """Name identifying the authenticated VMess user."""

    uuid: str
    """UUID used for VMess authentication."""

    alterId: int
    """Legacy VMess alternative ID count."""


class CodeAgentMultiplexerUser(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/service/ccm/#users
    2. https://sing-box.sagernet.org/configuration/service/ocm/#users
    """

    name: str
    """Name identifying the CCM/OCM API user."""

    token: str
    """Authentication token for the CCM/OCM API user."""
