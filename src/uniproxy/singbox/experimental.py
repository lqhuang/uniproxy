from __future__ import annotations

from collections.abc import Sequence
from typing import TypedDict


class CacheFile(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/cache-file/
    """

    enabled: bool | None
    """Enable cache file."""

    path: str | None
    """Path to the cache file."""

    cache_id: str | None
    """Identifier in the cache file."""

    store_fakeip: bool | None
    """Store fakeip in the cache file."""

    # store_rdrc: bool | None = field(
    #     default=None, metadata=version_info(deprecated=(1, 14, 0), removed=(1, 16, 0))
    # )
    # """Store rejected DNS response cache in the cache file."""

    # rdrc_timeout: str | None = field(
    #     default=None, metadata=version_info(deprecated=(1, 14, 0), removed=(1, 16, 0))
    # )
    # """Timeout of rejected DNS response cache."""

    store_dns: bool | None
    """Store DNS cache in the cache file."""

    buffer_size: str | int | None
    """Size of the write buffer."""

    flush_interval: str | None
    """Interval for flushing the write buffer automatically."""


class ClashApiOptions(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/clash-api/
    """

    external_controller: str | None
    """RESTful web API listening address. Clash API will be disabled if empty."""

    external_ui: str | None
    """
    A relative path to the configuration directory or an absolute path to a directory in which you put some static web resource. sing-box will then serve it at `http://{{external-controller}}/ui`.
    """

    external_ui_download_url: str | None
    """
    ZIP download URL for the external UI, will be used if the specified `external_ui` directory is empty.
    """

    external_ui_download_detour: str | None
    """The tag of the outbound to download the external UI."""

    secret: str | None
    """
    Secret for the RESTful API (optional) Authenticate by spedifying HTTP header `Authorization: Bearer ${secret}` ALWAYS set a secret if RESTful API is listening on 0.0.0.0.
    """

    default_mode: str | None
    """Default mode in clash, `Rule` will be used if empty."""

    access_control_allow_origin: str | Sequence[str] | None
    """CORS allowed origins, `*` will be used if empty."""

    access_control_allow_private_network: bool | None
    """Allow access from private network."""


class V2RayStatsServiceOptions(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/v2ray-api/#stats
    """

    enabled: bool | None
    """Enable statistics service."""

    inbounds: Sequence[str] | None
    """Inbound list to count traffic."""

    outbounds: Sequence[str] | None
    """Outbound list to count traffic."""

    users: Sequence[str] | None
    """User list to count traffic."""


class V2RayApiOptions(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/v2ray-api/
    """

    listen: str | None
    """gRPC API listening address. V2Ray API will be disabled if empty."""
    stats: V2RayStatsServiceOptions | None
    """Traffic statistics service settings."""


class Experimental(TypedDict):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/
    """

    cache_file: CacheFile
    """Persistent cache settings."""

    clash_api: ClashApiOptions
    """Clash-compatible control API settings."""

    v2ray_api: V2RayApiOptions
    """V2Ray-compatible statistics API settings."""
