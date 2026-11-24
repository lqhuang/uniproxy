"""Availability evidence for native attrs models (never serialized)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal, TypedDict, Unpack

type Platform = Literal["windows", "linux", "macos", "ios", "android"]
type Release = tuple[int, int] | tuple[int, int, int]


class Boundaries(TypedDict, total=False):
    since: Release | Literal[True]
    deprecated: Release | Literal[True]
    removed: Release | Literal[True]
    supported: bool


class Availability(Boundaries, total=False):
    platforms: Mapping[Platform, Boundaries]


class VersionInfo(Availability, total=False):
    values: Mapping[str, Availability]


class FieldMetadata(TypedDict):
    version_info: VersionInfo


def version_info(**info: Unpack[VersionInfo]) -> FieldMetadata:
    return {"version_info": info}
