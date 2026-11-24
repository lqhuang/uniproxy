from __future__ import annotations

from typing import Literal

from attrs import define

from ..base import AbstractSingBox


@define(kw_only=True)
class HttpV2RayTransport(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/v2ray-transport/#http
    """

    type: Literal["http"] = "http"
    """Selects `http` for the `type` field."""
    host: str | list[str] | None = None
    """Host name of the remote DERP server."""
    path: str | None = None
    """
    V2Ray's documentation says that the path between the server and the client must be consistent, but the actual code allows the client to add any suffix to the path. sing-box uses the same behavior as V2Ray, but note that the behavior does not exist in `WebSocket` and `HTTPUpgrade` transport.
    """
    method: str | None = None
    """Method of HTTP request."""
    headers: dict[str, str | list[str]] | None = None
    """Extra headers of HTTP request."""
    idle_timeout: str | None = None
    """In HTTP2 server:."""
    ping_timeout: str | None = None
    """In HTTP2 client:."""


@define(kw_only=True)
class WsV2RayTransport(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/v2ray-transport/#websocket
    """

    type: Literal["ws"] = "ws"
    """Selects `ws` for the `type` field."""
    path: str | None = None
    """Path of HTTP request."""
    headers: dict[str, str | list[str]] | None = None
    """Extra headers of HTTP request."""
    max_early_data: int | None = None
    """Allowed payload size is in the request. Enabled if not zero."""
    early_data_header_name: str | None = None
    """Early data is sent in path instead of header by default."""


@define(kw_only=True)
class QuicV2RayTransport(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/v2ray-transport/#quic
    """

    type: Literal["quic"] = "quic"
    """Selects `quic` for the `type` field."""


@define(kw_only=True)
class GrpcV2RayTransport(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/v2ray-transport/#grpc
    """

    type: Literal["grpc"] = "grpc"
    """Selects `grpc` for the `type` field."""
    service_name: str | None = None
    """Service name of gRPC."""
    idle_timeout: str | None = None
    """In standard gRPC server/client:."""
    ping_timeout: str | None = None
    """In standard gRPC server/client:."""
    permit_without_stream: bool | None = None
    """In standard gRPC client:."""


@define(kw_only=True)
class HttpupgradeV2RayTransport(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/v2ray-transport/#httpupgrade
    """

    type: Literal["httpupgrade"] = "httpupgrade"
    """Selects `httpupgrade` for the `type` field."""
    host: str | None = None
    """Host name of the remote DERP server."""
    path: str | None = None
    """Path of HTTP request."""
    headers: dict[str, str | list[str]] | None = None
    """Extra headers of HTTP request."""


type V2RayTransport = (
    HttpV2RayTransport
    | WsV2RayTransport
    | QuicV2RayTransport
    | GrpcV2RayTransport
    | HttpupgradeV2RayTransport
)
