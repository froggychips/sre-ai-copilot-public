"""Разбор и вычисление селекторов Calico (подмножество, которое живёт в Game).

Нужен предполётному чеку Deny (`netpol_preflight`): чтобы сказать, какие
наблюдавшиеся связи перережет политика, надо уметь ответить «попадает ли этот
namespace / этот под под `namespaceSelector` / `selector` правила».

Поддержано (всё, что встречается в GlobalNetworkPolicy кластера на 17.12.2026,
и соседние формы из документации Calico):

    all()  global()  has(k)  !has(k)
    k == 'v'   k != 'v'
    k in {'a', 'b'}   k not in {'a', 'b'}
    k starts with 'v'   k ends with 'v'   k contains 'v'
    !expr   (expr)   a && b   a || b

Семантика отрицаний — как у Calico: `k != 'v'` и `k not in {...}` истинны и
тогда, когда метки нет вовсе. Пустой селектор = `all()`.

Неподдержанное выражение — `SelectorError`; вызывающий показывает правило как
«не вычислено», а не угадывает.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

Labels = Mapping[str, str]
Predicate = Callable[[Labels], bool]


def _const(value: bool) -> Predicate:
    def p(_lbl: Labels) -> bool:
        return value
    return p


def _any(parts: Tuple[Predicate, ...]) -> Predicate:
    def p(lbl: Labels) -> bool:
        return any(x(lbl) for x in parts)
    return p


def _all(parts: Tuple[Predicate, ...]) -> Predicate:
    def p(lbl: Labels) -> bool:
        return all(x(lbl) for x in parts)
    return p


def _not(inner: Predicate) -> Predicate:
    def p(lbl: Labels) -> bool:
        return not inner(lbl)
    return p


def _has(key: str) -> Predicate:
    def p(lbl: Labels) -> bool:
        return key in lbl
    return p


def _eq(key: str, value: str) -> Predicate:
    def p(lbl: Labels) -> bool:
        return lbl.get(key) == value
    return p


def _in(key: str, values: FrozenSet[str]) -> Predicate:
    def p(lbl: Labels) -> bool:
        return lbl.get(key) in values
    return p


def _str_op(key: str, value: str, op: str) -> Predicate:
    def p(lbl: Labels) -> bool:
        if key not in lbl:
            return False
        v = lbl[key]
        if op == "starts":
            return v.startswith(value)
        if op == "ends":
            return v.endswith(value)
        return value in v
    return p


class SelectorError(ValueError):
    """Селектор не разобран: синтаксис вне поддержанного подмножества."""


_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<str>'[^']*'|"[^"]*")
      | (?P<op>&&|\|\||==|!=|!|\(|\)|\{|\}|,)
      | (?P<word>[A-Za-z0-9_./\-]+)
    )""",
    re.VERBOSE,
)


@dataclass(frozen=True)
class _Tok:
    kind: str  # str | op | word
    value: str


def _tokenize(text: str) -> List[_Tok]:
    out: List[_Tok] = []
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            raise SelectorError(f"не разобран селектор у позиции {pos}: {text!r}")
        pos = m.end()
        if m.group("str") is not None:
            out.append(_Tok("str", m.group("str")[1:-1]))
        elif m.group("op") is not None:
            out.append(_Tok("op", m.group("op")))
        else:
            out.append(_Tok("word", m.group("word")))
    return out


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.toks = _tokenize(text)
        self.i = 0

    def _peek(self, k: int = 0) -> Optional[_Tok]:
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else None

    def _take(self) -> _Tok:
        t = self._peek()
        if t is None:
            raise SelectorError(f"неожиданный конец селектора: {self.text!r}")
        self.i += 1
        return t

    def _expect(self, kind: str, value: Optional[str] = None) -> _Tok:
        t = self._take()
        if t.kind != kind or (value is not None and t.value != value):
            raise SelectorError(f"ожидалось {value or kind}, получено {t.value!r} в {self.text!r}")
        return t

    def _is(self, kind: str, value: Optional[str] = None, k: int = 0) -> bool:
        t = self._peek(k)
        return t is not None and t.kind == kind and (value is None or t.value == value)

    def parse(self) -> Predicate:
        if not self.toks:
            return _const(True)
        pred = self._or()
        if self._peek() is not None:
            raise SelectorError(f"лишний хвост селектора: {self.text!r}")
        return pred

    def _or(self) -> Predicate:
        parts = [self._and()]
        while self._is("op", "||"):
            self._take()
            parts.append(self._and())
        if len(parts) == 1:
            return parts[0]
        return _any(tuple(parts))

    def _and(self) -> Predicate:
        parts = [self._unary()]
        while self._is("op", "&&"):
            self._take()
            parts.append(self._unary())
        if len(parts) == 1:
            return parts[0]
        return _all(tuple(parts))

    def _unary(self) -> Predicate:
        if self._is("op", "!"):
            self._take()
            return _not(self._unary())
        if self._is("op", "("):
            self._take()
            inner = self._or()
            self._expect("op", ")")
            return inner
        return self._term()

    def _set(self) -> Tuple[str, ...]:
        self._expect("op", "{")
        vals: List[str] = []
        while not self._is("op", "}"):
            vals.append(self._expect("str").value)
            if self._is("op", ","):
                self._take()
        self._expect("op", "}")
        return tuple(vals)

    def _term(self) -> Predicate:
        t = self._take()
        if t.kind != "word":
            raise SelectorError(f"ожидалось имя метки, получено {t.value!r} в {self.text!r}")
        if t.value in ("all", "global") and self._is("op", "("):
            self._take()
            self._expect("op", ")")
            return _const(True)
        if t.value == "has" and self._is("op", "("):
            self._take()
            key = self._expect("word").value
            self._expect("op", ")")
            return _has(key)
        key = t.value
        if self._is("op", "=="):
            self._take()
            return _eq(key, self._expect("str").value)
        if self._is("op", "!="):
            self._take()
            return _not(_eq(key, self._expect("str").value))
        if self._is("word", "in"):
            self._take()
            return _in(key, frozenset(self._set()))
        if self._is("word", "not") and self._is("word", "in", 1):
            self._take()
            self._take()
            return _not(_in(key, frozenset(self._set())))
        if self._is("word", "starts") and self._is("word", "with", 1):
            self._take()
            self._take()
            return _str_op(key, self._expect("str").value, "starts")
        if self._is("word", "ends") and self._is("word", "with", 1):
            self._take()
            self._take()
            return _str_op(key, self._expect("str").value, "ends")
        if self._is("word", "contains"):
            self._take()
            return _str_op(key, self._expect("str").value, "contains")
        raise SelectorError(f"неподдержанный оператор после {key!r} в {self.text!r}")


@lru_cache(maxsize=512)
def compile_selector(text: Optional[str]) -> Predicate:
    """Скомпилировать селектор в предикат над метками. Кэшируется: политик
    единицы, а связей — десятки тысяч."""
    return _Parser(text or "").parse()


def matches(text: Optional[str], labels: Labels) -> bool:
    return compile_selector(text)(labels)


def namespace_labels(namespace: str, labels: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Метки namespace так, как их видит Calico: плюс `projectcalico.org/name`."""
    out = dict(labels or {})
    out["projectcalico.org/name"] = namespace
    return out


def endpoint_labels(namespace: str, labels: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Метки пода так, как их видит Calico: плюс `projectcalico.org/namespace`."""
    out = dict(labels or {})
    out["projectcalico.org/namespace"] = namespace
    out.setdefault("projectcalico.org/orchestrator", "k8s")
    return out
