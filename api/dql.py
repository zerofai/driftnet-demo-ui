"""
Composable DQL (Driftnet Query Language) helpers.

Always parenthesize sub-expressions so that nested combinators work correctly
regardless of operator precedence rules applied by the server.
"""


def dql_and(*parts: str) -> str:
    return "(" + " AND ".join(parts) + ")"


def dql_or(*parts: str) -> str:
    return "(" + " OR ".join(parts) + ")"


def dql_not(part: str) -> str:
    return f"NOT ({part})"
