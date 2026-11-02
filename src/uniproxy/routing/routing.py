from __future__ import annotations

from collections.abc import Iterable, Sequence

from xattrs import define, field

from uniproxy.mihomo.providers import RuleProvider as ClashRuleProvider
from uniproxy.mihomo.rules import Rule as ClashRule
from uniproxy.singbox.dns_rules import DnsAction
from uniproxy.singbox.route import RuleSet
from uniproxy.singbox.route_rules import RouteAction
from uniproxy.surge.rules import Rule as SurgeRule


@define
class SingBoxRouting:
    """
    SingBox routing types and utils.

    1. DNS rules
    2. Routing rules
    3. Rule sets
    """

    route_rules: Sequence[RouteAction] = field(factory=tuple)
    dns_rules: Sequence[DnsAction] = field(factory=tuple)
    rule_sets: Sequence[RuleSet] = field(factory=tuple)


@define
class SurgeRouting:
    rules: Sequence[SurgeRule] = field(factory=tuple)


@define
class ClashRouting:
    rules: Sequence[ClashRule] = field(factory=tuple)
    rule_providers: Sequence[ClashRuleProvider] = field(factory=tuple)


type PolicyRouting = SingBoxRouting | SurgeRouting | ClashRouting
