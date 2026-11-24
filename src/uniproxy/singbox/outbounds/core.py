from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, NewType, assert_never

from ..base import BaseOutbound

if TYPE_CHECKING:
    from .outs import Outbound


OutboundTag = NewType("OutboundTag", str)


def from_outbound_or_tagstr(x: Outbound | str) -> OutboundTag:
    match x:
        case BaseOutbound() as o:
            return OutboundTag(o.to_tag)
        case str():
            return OutboundTag(x)
        case _:
            assert_never(x)


def maybe_from_outbound_or_tagstr(x: Outbound | str | None) -> OutboundTag | None:
    match x:
        case None:
            return None
        case BaseOutbound() as o:
            return OutboundTag(o.to_tag)
        case str():
            return OutboundTag(x)
        case _:
            assert_never(x)


def map_from_outbound_or_tagstr(xs: Sequence[Outbound | str]) -> Sequence[OutboundTag]:
    return tuple(from_outbound_or_tagstr(i) for i in xs)
