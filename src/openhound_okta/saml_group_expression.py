"""Strict parser for two narrow forms of Okta group attribute expressions.

Okta lets a SAML attribute statement list expressions that each test one group
and give one fixed value, for example::

    isMemberOfGroupName("Admins") ? "arn:...:role/admin,arn:...:saml-provider/okta" : null

It can also give one or more fixed values as a list::

    isMemberOfGroupName("Admins") ? {"role-a", "role-b"} : {}

One quoted constant gives every eligible user that value::

    "arn:...:role/admin,arn:...:saml-provider/okta"

The parser accepts only these forms (see `docs/saml.md`, section SAML attribute
values from group expressions). They are not an Okta Expression Language evaluator:
every other text is refused so that the caller can mark the claim value
incomplete.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Literal

GroupSelector = Literal["id", "name"]
GroupExpressionForm = Literal["string", "list"]

# String literals carry no quote or escape. This keeps a comma inside a literal
# (an AWS role/provider pair) from being read as an element separator.
_LITERAL = r'"([^"\\]+)"'
_LITERAL_PATTERN = r'"[^"\\]+"'
_GROUP_TEST = rf"isMemberOfGroup(Name)?\(\s*{_LITERAL}\s*\)\s*\?\s*"
_ELEMENT = rf"\s*{_GROUP_TEST}{_LITERAL}\s*:\s*null\s*"
_LIST_ELEMENT = (
    rf"\s*{_GROUP_TEST}\{{\s*({_LITERAL_PATTERN}"
    rf"(?:\s*,\s*{_LITERAL_PATTERN})*)\s*\}}\s*:\s*\{{\s*\}}\s*"
)
# The preprocessed expression joins the native list of expressions with ",".
_EXPRESSION = re.compile(rf"{_ELEMENT}(?:,{_ELEMENT})*")
_ELEMENTS = re.compile(_ELEMENT)
_LIST_EXPRESSION = re.compile(rf"{_LIST_ELEMENT}(?:,{_LIST_ELEMENT})*")
_LIST_ELEMENTS = re.compile(_LIST_ELEMENT)
_LIST_VALUES = re.compile(_LITERAL)
# A whole expression that is one literal. A joined field or function does not
# fullmatch, so it is refused.
_FIXED_VALUE = re.compile(rf"\s*{_LITERAL}\s*")


@dataclass(frozen=True)
class GroupTest:
    """One membership test and the values it gives when the user matches."""

    selector: GroupSelector
    group: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class ParsedGroupTests:
    """Group tests and the expression form that produced them."""

    form: GroupExpressionForm
    tests: tuple[GroupTest, ...]


@dataclass(frozen=True)
class GroupTestResult:
    """Values from passing tests and whether any test failed."""

    values: list[str]
    has_failed_test: bool


# Answers whether the user is in the group: True or False when the collected
# data proves it, None when it cannot (ambiguous group, missing membership).
MembershipCheck = Callable[[GroupSelector, str], bool | None]


def parse_group_tests(expression: str | None) -> ParsedGroupTests | None:
    """Return the tests of a supported expression, or None for any other text."""

    if not expression:
        return None
    if _EXPRESSION.fullmatch(expression):
        tests = tuple(
            GroupTest("name" if by_name else "id", group, (value,))
            for by_name, group, value in _ELEMENTS.findall(expression)
        )
        return ParsedGroupTests("string", tests)
    if _LIST_EXPRESSION.fullmatch(expression):
        tests = tuple(
            GroupTest(
                "name" if by_name else "id",
                group,
                tuple(_LIST_VALUES.findall(values)),
            )
            for by_name, group, values in _LIST_ELEMENTS.findall(expression)
        )
        return ParsedGroupTests("list", tests)
    return None


def parse_fixed_value(expression: str | None) -> str | None:
    """Return the value of a one-constant expression, or None for any other text."""

    if not expression:
        return None
    match = _FIXED_VALUE.fullmatch(expression)
    return match.group(1) if match else None


def evaluate_group_tests(
    parsed: ParsedGroupTests, is_member: MembershipCheck | None
) -> GroupTestResult | None:
    """Return passing values and failures, or None when membership is unproven.

    One test without proof makes the whole result unknown: a known-empty list
    must never hide a role the user could have.
    """

    values: list[str] = []
    has_failed_test = False
    for test in parsed.tests:
        member = is_member(test.selector, test.group) if is_member else None
        if member is None:
            return None
        if member:
            values.extend(value for value in test.values if value not in values)
        else:
            has_failed_test = True
    return GroupTestResult(values, has_failed_test)
