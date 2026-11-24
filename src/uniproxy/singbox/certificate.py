from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from xattrs import define

from .base import AbstractSingBox


@define()
class Certificate(AbstractSingBox):
    """
    Certificate

    Structure:

    ```json
    {
        "store": "",
        "certificate": [],
        "certificate_path": [],
        "certificate_directory_path": []
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/certificate/
    """

    store: Literal["system", "mozilla", "chrome", "none"] | None = None
    """The default X509 trusted CA certificate list."""

    certificate: Sequence[str] | None = None
    """The certificate line array to trust, in PEM format."""

    certificate_path: Sequence[str] | None = None
    """Files containing additional trusted PEM certificates."""

    certificate_directory_path: Sequence[str] | None = None
    """Directories containing additional trusted PEM certificates."""
