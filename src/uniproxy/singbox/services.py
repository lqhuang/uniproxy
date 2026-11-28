from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Literal

from attrs import define, field

from uniproxy.versions import version_info

from .base import AbstractSingBox, BaseService
from .http_clients import HttpClient
from .shared.auth import CodeAgentMultiplexerUser, HysteriaRealmUser
from .shared.derp import DerpMesh, DerpStun, DerpVerifyClientUrl
from .shared.mixin import (
    DialFieldsMixin,
    Http2FieldsMixin,
    ListenableMixin,
    ListenFieldsMixin,
)
from .shared.tls import InboundTLS

__all__ = (
    "ApiService",
    "CcmService",
    "DerpMesh",
    "DerpService",
    "DerpStun",
    "DerpVerifyClientUrl",
    "HysteriaRealmService",
    "OcmService",
    "ResolvedService",
    "SsmApiService",
    "UsbIpClientService",
    "UsbIpDeviceMatch",
    "UsbIpServerService",
)


@define
class Dashboard(AbstractSingBox):
    """
    Web dashboard downloaded and served by the sing-box API service.

    References:

    1. https://sing-box.sagernet.org/configuration/service/api/#dashboard
    """

    enabled: bool | None = None
    """Enable the dashboard."""
    path: str | None = None
    """Directory the dashboard files are stored in."""
    download_url: str | None = None
    """Download URL of the dashboard archive (zip)."""
    http_client: HttpClient | None = None
    """HTTP client used to download the dashboard."""
    update_interval: int | None = None
    """
    Update interval of the dashboard.

    `1d` will be used by default.
    """


@define(slots=False)
class _SingBoxApiMixin:
    secret: str | None = None
    """Secret for the API."""

    access_control_allow_origin: Sequence[str] | None = None
    """CORS allowed origins, `*` will be used if empty."""

    access_control_allow_private_network: bool | None = None
    """Allow access from private network."""

    dashboard: Dashboard | bool | str | None = None
    """
    Web dashboard downloaded and served over the API listener at `/dashboard/`; other browser
    requests are redirected to it.

    The object can be replaced with a boolean value (equivalent to `{ "enabled": <bool> }`),
    or with a string path (equivalent to `{ "enabled": true, "path": "<string>" }`).
    """

    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""


@define
class ApiService(ListenFieldsMixin, _SingBoxApiMixin, ListenableMixin, BaseService):
    """
    sing-box API

    > [!NEW]
    >
    > Since sing-box 1.14.0

    The sing-box API service is a gRPC server for observing and controlling the running sing-box instance.

    Structure:


    ```json
    {
        "type": "api",

        ... // Listen Fields

        "secret": "",
        "access_control_allow_origin": [],
        "access_control_allow_private_network": false,
        "dashboard": {
            "enabled": true,
            "path": "",
            "download_url": "",
            "http_client": "", // or {}
            "update_interval": ""
        },
        "tls": {}
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/service/api/
    """

    type: Literal["api"] = "api"


@define(slots=False)
class _DerpMixin:
    config_path: str
    """Derper configuration file path."""

    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""

    verify_client_endpoint: Sequence[str] | None = None
    """Tailscale endpoints tags to verify clients."""

    verify_client_url: Sequence[str | DerpVerifyClientUrl] | None = None
    """URL to verify clients."""

    verify_client_inbound: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Tailcat inbound tags to verify clients."""

    verify_client_key: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Tailcat public keys to verify clients."""

    home: str | None = None
    """
    What to serve at the root path. It may be left empty (the default, for a default homepage),
    `blank` for a blank page, or a URL to redirect to.
    """

    mesh_with: Sequence[DerpMesh] | None = None
    """Mesh with other DERP servers."""

    mesh_psk: str | None = None
    """Pre-shared key for DERP mesh."""

    mesh_psk_file: str | None = None
    """Pre-shared key file for DERP mesh."""

    stun: int | DerpStun | None = None
    """STUN server listen options."""


@define()
class DerpService(ListenFieldsMixin, _DerpMixin, ListenableMixin, BaseService):
    """
    Tailscale DERP relay service.

    References:

    1. https://sing-box.sagernet.org/configuration/service/derp/
    """

    type: Literal["derp"] = "derp"


@define(slots=False)
class _ResolvedMixin:
    listen: str | None = None
    """
    Listen address.

    `127.0.0.53` will be used by default.
    """

    listen_port: int | None = None
    """
    Listen port.

    `53` will be used by default.
    """


@define()
class ResolvedService(ListenFieldsMixin, _ResolvedMixin, BaseService):
    """
    Service that provides a systemd-resolved-compatible DNS interface.

    References:

    1. https://sing-box.sagernet.org/configuration/service/resolved/
    """

    type: Literal["resolved"] = "resolved"


@define(slots=False)
class _SsmApiMixin:
    servers: Mapping[str, str]
    """Map of HTTP endpoints to Shadowsocks inbound tags."""

    cache_path: str | None = None
    """
    If set, when the server is about to stop, traffic and user state will be saved to the specified
    JSON file to be restored on the next startup.
    """

    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""


@define()
class SsmApiService(ListenFieldsMixin, BaseService):
    """
    Service that manages Shadowsocks servers through the SSM API.

    References:

    1. https://sing-box.sagernet.org/configuration/service/ssm-api/
    """

    type: Literal["ssm-api"] = "ssm-api"


@define(slots=False)
class _CodeAgentMultiplexerMixin:
    credential_path: str | None = None
    """Path to the Claude Code OAuth credentials file."""

    usages_path: str | None = None
    """Path to the file for storing aggregated API usage statistics."""

    users: Sequence[CodeAgentMultiplexerUser] | None = None
    """List of authorized users for token authentication."""

    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""

    headers: dict[str, str | Sequence[str]] | None = None
    """Custom HTTP headers to send to the Claude API."""


@define()
class CcmService(
    ListenFieldsMixin, _CodeAgentMultiplexerMixin, ListenableMixin, BaseService
):
    """
    Claude Code Multiplexer service.

    References:

    1. https://sing-box.sagernet.org/configuration/service/ccm/
    """

    type: Literal["ccm"] = "ccm"


@define()
class OcmService(
    ListenFieldsMixin, _CodeAgentMultiplexerMixin, ListenableMixin, BaseService
):
    """
    OpenAI Codex Multiplexer service.

    References:

    1. https://sing-box.sagernet.org/configuration/service/ocm/
    """

    type: Literal["ocm"] = "ocm"


@define(slots=False)
class _HysteriaRealmMixin:
    users: Sequence[HysteriaRealmUser] | None = None
    """Authorized users."""

    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""


@define()
class HysteriaRealmService(
    ListenFieldsMixin, Http2FieldsMixin, ListenableMixin, BaseService
):
    """
    Rendezvous service for Hysteria2 NAT traversal.

    References:

    1. https://sing-box.sagernet.org/configuration/service/hysteria-realm/
    """

    type: Literal["hysteria-realm"] = "hysteria-realm"


@define()
class UsbIpDeviceMatch(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/service/usbip-server/#devices
    """

    bus_id: str | None = None
    """USB bus identifier to match."""
    vendor_id: int | None = None
    """USB vendor identifier to match."""
    product_id: int | None = None
    """USB product identifier to match."""
    serial: str | None = None
    """USB device serial number to match."""


@define(slots=False)
class _UsbipServerMixin:
    listen: str
    """Listen address."""

    listen_port: int | None = None
    """USB/IP server port. Defaults to `3240`."""

    # TODO: Compatibility issue
    provider: Literal["default", "dynamic"] | None = None
    """
    The device source provider. `default` or `dynamic`.

    > [!Note]
    >
    > The `default` provider is only supported when running directly via the CLI on Linux, Windows, and macOS, and requires elevated privileges.
    """

    devices: Sequence[UsbIpDeviceMatch] | None = None
    """List of device matches selecting which local USB devices to export."""


@define()
class UsbIpServerService(ListenFieldsMixin, _UsbipServerMixin, BaseService):
    """
    USB/IP server service that exports local devices matched by configuration.

    References:

    1. https://sing-box.sagernet.org/configuration/service/usbip-server/#devices
    """

    type: Literal["usbip-server"] = "usbip-server"

    def __attrs_post_init__(self) -> None:
        if self.provider == "default" and (not self.devices):
            raise ValueError(
                "The 'default' provider requires at least one device match."
            )


@define(slots=False)
class _UsbipClientMixin:
    server: str
    """The remote `usbip-server` address."""

    server_port: int | None = None
    """The remote `usbip-server` port. Defaults to `3240`."""

    devices: Sequence[UsbIpDeviceMatch] | None = None
    """
    List of device matches selecting which remote devices to import. If empty, all exported devices
    are imported.
    """


@define()
class UsbIpClientService(DialFieldsMixin, _UsbipClientMixin, BaseService):
    """
    Service that imports remote USB devices over USB/IP.

    References:

    1. https://sing-box.sagernet.org/configuration/service/usbip-client/
    """

    type: Literal["usbip-client"] = "usbip-client"


type Service = (
    ApiService
    | DerpService
    | HysteriaRealmService
    | ResolvedService
    | CcmService
    | OcmService
    | SsmApiService
    | UsbIpClientService
    | UsbIpServerService
)
