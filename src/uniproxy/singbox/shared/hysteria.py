from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Literal

from attrs import define, field

from ..base import AbstractSingBox
from ..http_clients import maybe_from_http_client_or_tagstr

if TYPE_CHECKING:
    from ..http_clients import HttpClientTag
    from .common import DomainResolver


@define(slots=False)
class _BaseHysteria2Obfs(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#obfstype
    """

    password: str
    """QUIC traffic obfuscator password."""


class Hysteria2SalamanderObfs(_BaseHysteria2Obfs):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#obfstype
    """

    type: Literal["salamander"] = "salamander"


class Hysteria2GeckoObfs(_BaseHysteria2Obfs):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#obfstype
    """

    min_packet_size: int | None = None
    """Minimum on-wire packet size in bytes. Gecko only."""
    max_packet_size: int | None = None
    """Maximum on-wire packet size in bytes. Gecko only."""

    type: Literal["gecko"] = "gecko"


type Hysteria2Obfs = Hysteria2SalamanderObfs | Hysteria2GeckoObfs


@define()
class Hysteria2RealmPortMapping(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#realmport_mapping
    """

    enabled: bool | None = None
    """Enable port mapping."""
    timeout: str | None = None
    """Timeout for gateway discovery and mapping operations."""
    lifetime: str | None = None
    """Lease lifetime of the mapping."""


@define()
class Hysteria2Realm(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#realm
    2. https://sing-box.sagernet.org/configuration/outbound/hysteria2/#realm
    """

    realm_id: str
    """
    Slot identifier on the realm.

    1–64 characters, must match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.

    Inbound and outbounds must use the same realm_id to find this server.
    """

    server_url: str
    """Realm rendezvous service URL."""

    token: str
    """
    Bearer token for the realm. Must match one of `users[].token` configured on the realm.
    """

    stun_servers: Sequence[str]
    """
    List of STUN servers (`host` or `host:port`) used to discover this client's public addresses.
    """

    stun_domain_resolver: DomainResolver | None = None
    """
    Set domain resolver to use for resolving STUN server domain names.
    """

    ip_version: Literal[4, 6] | None = None
    """
    Restrict realm connections (STUN, hole punching, and the resulting QUIC path) to a single IP version.

    `4` or `6`. Both are used if empty.

    The `listen` address must be compatible with the selected version.
    """

    port_mapping: Hysteria2RealmPortMapping | None = None
    """Maintain a UDP port mapping on the local gateway via UPnP or NAT-PMP."""

    http_client: HttpClientTag | None = field(
        default=None, converter=maybe_from_http_client_or_tagstr
    )
    """HTTP client used to talk to the realm."""

    def __attrs_post_init__(self) -> None:
        if self.port_mapping is not None and self.ip_version == 6:
            raise ValueError(
                "'port_mapping' requires IPv4, cannot be used with IPv6 only."
            )


@define
class _BaseHysteria2Masquerade(AbstractSingBox): ...


@define()
class Hysteria2MasqueradeFile(_BaseHysteria2Masquerade):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#masqueradetype
    """

    directory: str | None = None
    """File server root directory."""

    type: Literal["file"] = "file"


@define()
class Hysteria2MasqueradeProxy(_BaseHysteria2Masquerade):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#masqueradetype
    """

    url: str | None = None
    """Reverse proxy target URL."""

    rewrite_host: bool | None = None
    """Rewrite the `Host` header to the target URL."""

    type: Literal["proxy"] = "proxy"


@define()
class Hysteria2MasqueradeString(_BaseHysteria2Masquerade):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/#masqueradetype
    """

    status_code: int | None = None
    """Fixed response status code."""

    headers: Mapping[str, str | Sequence[str]] | None = None
    """Fixed response headers."""

    content: str | None = None
    """Fixed response content."""

    type: Literal["string"] = "string"


type Hysteria2Masquerade = (
    Hysteria2MasqueradeFile | Hysteria2MasqueradeProxy | Hysteria2MasqueradeString
)
