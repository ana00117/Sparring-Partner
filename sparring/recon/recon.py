import re
from pathlib import Path

from sparring.domain.events import ReconCompleted
from sparring.domain.manifest import Manifest
from sparring.domain.model import Hypothesis, Lead, Route
from sparring.red.strategies import StrategyRegistry
from sparring.workspace import changed_lines

from .leads import find_leads
from .routes import called_names, extract_routes, functions


class Recon:
    """Maps a diff to the HTTP routes it can reach and ranks attack hypotheses for those routes only."""

    def __init__(self, strategies: StrategyRegistry):
        self._strategies = strategies

    def run(self, base: Path, head: Path, manifest: Manifest) -> ReconCompleted:
        changes = changed_lines(base, head)
        app_changes = {
            name: lines
            for name, lines in changes.items()
            if name.endswith(".py") and name.startswith(f"{manifest.package}/") and lines
        }
        if not app_changes:
            return self._skip(changes, "No application code changed, so there is nothing to attack.")

        sources = {
            path.relative_to(head).as_posix(): path.read_text()
            for path in sorted((head / manifest.package).rglob("*.py"))
        }
        routes = [route for name, source in sources.items() for route in extract_routes(source, name)]
        changed_functions = {
            node.name
            for name, lines in app_changes.items()
            if name in sources
            for node in functions(sources[name])
            if lines.intersection(range(node.lineno, node.end_lineno + 1))
        }
        handlers = {(name, node.name): node for name, source in sources.items() for node in functions(source)}
        reachable = []
        for route in routes:
            direct = app_changes.get(route.file, set()).intersection(range(route.line, route.end_line + 1))
            calls = called_names(handlers[(route.file, route.handler)]) & changed_functions
            if direct or calls:
                reachable.append((route, bool(direct), calls))

        leads = [
            lead
            for name, lines in app_changes.items()
            if name in sources
            for lead in find_leads(sources[name], name, lines, manifest, [r for r in routes if r.file == name])
        ]
        if not reachable:
            return self._skip(changes, "No HTTP route reaches the changed code.", leads)

        hypotheses = self._hypotheses(reachable, leads, manifest)
        return ReconCompleted(
            changed_files=tuple(sorted(changes)),
            routes=tuple(route for route, _, _ in reachable),
            hypotheses=tuple(hypotheses),
            leads=tuple(leads),
            skipped=not hypotheses,
            reason="" if hypotheses else "The reachable routes offer nothing the registered strategies can attack.",
        )

    def _hypotheses(
        self, reachable: list[tuple[Route, bool, set[str]]], leads: list[Lead], manifest: Manifest
    ) -> list[Hypothesis]:
        ranked = []
        for route, direct, calls in reachable:
            scope = {route.handler} | calls
            for strategy in self._strategies.all():
                relevant = [lead for lead in leads if lead.rule in strategy.lead_rules and lead.handler in scope]
                for param in strategy.targets(route, manifest):
                    matching = [lead for lead in relevant if _about(lead, param)]
                    score = 1 + (5 if direct else 0) + 10 * len(matching)
                    ranked.append((score, route, strategy.name, param, matching))
        ranked.sort(key=lambda item: (-item[0], item[1].path, item[2], item[3] or ""))
        return [
            Hypothesis(
                id=f"H{index}",
                strategy=name,
                route=route,
                param=param,
                score=score,
                leads=tuple(f"{lead.rule}@{lead.file}:{lead.line}" for lead in matching),
            )
            for index, (score, route, name, param, matching) in enumerate(ranked, start=1)
        ]

    @staticmethod
    def _skip(changes: dict, reason: str, leads: list[Lead] | None = None) -> ReconCompleted:
        return ReconCompleted(
            changed_files=tuple(sorted(changes)),
            routes=(),
            hypotheses=(),
            leads=tuple(leads or ()),
            skipped=True,
            reason=reason,
        )


def _about(lead: Lead, param: str | None) -> bool:
    """A lead that names an interpolated expression only supports the hypothesis on that parameter."""
    named = re.findall(r"`([^`]+)`", lead.message)
    return not named or param is None or param in named
