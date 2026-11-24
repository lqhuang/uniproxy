from __future__ import annotations

from attrs import define, field

from uniproxy.versions import version_info

from .base import AbstractSingBox


@define(frozen=True)
class CacheFile(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/cache-file/
    """

    enabled: bool | None = None
    """Enable cache file."""

    path: str | None = None
    """Path to the cache file."""

    cache_id: str | None = None
    """Identifier in the cache file."""

    store_fakeip: bool | None = None
    """Store fakeip in the cache file."""

    store_rdrc: bool | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0), removed=(1, 16, 0))
    )
    """Store rejected DNS response cache in the cache file."""

    rdrc_timeout: str | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0), removed=(1, 16, 0))
    )
    """Timeout of rejected DNS response cache."""

    store_dns: bool | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """Store DNS cache in the cache file."""

    buffer_size: str | int | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Size of the write buffer."""

    flush_interval: str | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Interval for flushing the write buffer automatically."""


@define(frozen=True)
class ClashAPIOptions(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/clash-api/
    """

    external_controller: str | None = None
    """RESTful web API listening address. Clash API will be disabled if empty."""

    external_ui: str | None = None
    """
    A relative path to the configuration directory or an absolute path to a directory in which you put some static web resource. sing-box will then serve it at `http://{{external-controller}}/ui`.
    """

    external_ui_download_url: str | None = None
    """
    ZIP download URL for the external UI, will be used if the specified `external_ui` directory is empty.
    """

    external_ui_download_detour: str | None = None
    """The tag of the outbound to download the external UI."""

    secret: str | None = None
    """
    Secret for the RESTful API (optional) Authenticate by spedifying HTTP header `Authorization: Bearer ${secret}` ALWAYS set a secret if RESTful API is listening on 0.0.0.0.
    """

    default_mode: str | None = None
    """Default mode in clash, `Rule` will be used if empty."""

    access_control_allow_origin: str | list[str] | None = field(
        default=None, metadata=version_info(since=(1, 10, 0))
    )
    """CORS allowed origins, `*` will be used if empty."""

    access_control_allow_private_network: bool | None = field(
        default=None, metadata=version_info(since=(1, 10, 0))
    )
    """Allow access from private network."""


@define(frozen=True)
class V2RayStatsServiceOptions(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/v2ray-api/#stats
    """

    enabled: bool | None = None
    """Enable statistics service."""
    inbounds: list[str] | None = None
    """Inbound list to count traffic."""
    outbounds: list[str] | None = None
    """Outbound list to count traffic."""
    users: list[str] | None = None
    """User list to count traffic."""


@define(frozen=True)
class V2RayAPIOptions(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/v2ray-api/
    """

    listen: str | None = None
    """gRPC API listening address. V2Ray API will be disabled if empty."""
    stats: V2RayStatsServiceOptions | None = None
    """Traffic statistics service settings."""


@define(frozen=True)
class Experimental(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/experimental/
    """

    cache_file: CacheFile | None = None
    """Persistent cache settings."""

    clash_api: ClashAPIOptions | None = None
    """Clash-compatible control API settings."""

    v2ray_api: V2RayAPIOptions | None = None
    """V2Ray-compatible statistics API settings."""
