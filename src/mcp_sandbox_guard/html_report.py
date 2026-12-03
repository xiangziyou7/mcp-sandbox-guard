"""Standalone deterministic audit charts generated from benchmark evidence."""

from html import escape
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ._benchmark import BenchmarkSuite


def render_report(suite: "BenchmarkSuite") -> str:
    rows = []
    for scenario in suite.scenarios:
        count = sum(c.passed for c in scenario.checks)
        total = len(scenario.checks)
        width = 160 * count // max(1, total)
        failures = ", ".join(escape(c.name) for c in scenario.checks if not c.passed)
        rows.append(
            f'<tr><th scope="row">{escape(scenario.name)}</th><td>{count}/{total}</td>'
            f'<td><svg viewBox="0 0 160 12" width="160" height="12" aria-hidden="true">'
            f'<rect width="160" height="12" fill="#e1e4ea"/>'
            f'<rect width="{width}" height="12" fill="#196854"/></svg></td>'
            f"<td>{failures or 'None'}</td></tr>"
        )
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>MCP guard audit</title>'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<style>body{font:1rem Inter,system-ui,sans-serif;color:#182824;margin:4vw}"
        "main{max-width:64rem;margin:auto}table{border-collapse:collapse;width:100%}"
        "caption{text-align:left;padding:.5em 0}th[scope=row]{overflow-wrap:anywhere}"
        "svg{max-width:100%;height:auto}@media(max-width:34rem){th,td{font-size:.85rem}}"
        "th,td{padding:.7em;text-align:left;border-bottom:1px solid #ddd}code{overflow-wrap:anywhere}"
        f"</style><main><h1>MCP guard audit</h1><table><caption>{len(rows)} benchmark scenarios"
        f" &middot; {sum(len(s.checks) for s in suite.scenarios)} checks"
        "</caption><thead><tr><th>Scenario</th><th>Passed</th>"
        "<th>Pass rate</th><th>Failed checks</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table><p>Suite SHA-256 <code>"
        + escape(suite.sha256)
        + "</code></p></main></html>\n"
    )
