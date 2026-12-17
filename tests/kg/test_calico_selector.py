"""Селекторы Calico: подмножество, которое живёт в политиках Game (TICKET-19745)."""
import pytest

from app.knowledge_graph.calico_selector import (SelectorError,
                                                 endpoint_labels, matches,
                                                 namespace_labels)

NS = "projectcalico.org/name"


@pytest.mark.parametrize("sel,labels,expected", [
    ("", {}, True),
    ("all()", {"a": "b"}, True),
    (f"{NS} starts with 'squad-'", {NS: "squad-9-shared"}, True),
    (f"{NS} starts with 'squad-'", {NS: "preprod-shared"}, False),
    (f"{NS} == 'monitoring'", {NS: "monitoring"}, True),
    ("app != 'global-admin'", {}, True),  # нет метки — != истинно, как в Calico
    ("app != 'global-admin'", {"app": "global-admin"}, False),
    (f"{NS} in {{'a', 'b'}}", {NS: "b"}, True),
    (f"{NS} not in {{'a', 'b'}}", {}, True),
    ("has(app)", {"app": "x"}, True),
    ("!has(app)", {"app": "x"}, False),
    ("app ends with '-db'", {"app": "town-db"}, True),
    ("app contains 'own'", {"app": "town-db"}, True),
    (f"!({NS} starts with 'squad-' || {NS} in {{'statics', 'monitoring'}})", {NS: "mcp"}, True),
    (f"!({NS} starts with 'squad-' || {NS} in {{'statics', 'monitoring'}})", {NS: "statics"}, False),
    ("app != 'town-grainhost' && app.kubernetes.io/component != 'primary'",
     {"app": "town", "app.kubernetes.io/component": "primary"}, False),
    ('app == "double"', {"app": "double"}, True),
])
def test_selector_semantics(sel, labels, expected):
    assert matches(sel, labels) is expected


@pytest.mark.parametrize("sel", ["app ~= 'x'", "app ==", "(app == 'x'", "app == 'x' extra"])
def test_unsupported_raises(sel):
    with pytest.raises(SelectorError):
        matches(sel, {})


def test_calico_implicit_labels():
    assert namespace_labels("mcp", {"team": "x"}) == {"team": "x", NS: "mcp"}
    assert endpoint_labels("mcp", {"app": "y"})["projectcalico.org/namespace"] == "mcp"
