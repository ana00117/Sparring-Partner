"""Renders the PR comment and check-run summary. Anything that came from the target app or an agent is placed in
code blocks and stripped of backtick fences, so it cannot inject Markdown or HTML into the PR."""

from dataclasses import dataclass, field

from sparring.domain.model import Finding, Lead, RegressionTest

TITLES = {
    "PASS": "No exploit proven",
    "FIXED": "Exploits proven and fixed, patch waiting for review",
    "BLOCKED": "Proven exploit without a verified fix",
    "INCONCLUSIVE": "Bout did not finish",
}


@dataclass
class FindingReport:
    finding: Finding
    status: str
    rounds: int
    test: RegressionTest | None = None
    last_reason: str = ""


@dataclass
class Report:
    verdict: str
    conclusion: str
    reasons: tuple[str, ...]
    policy: str
    attestation_digest: str
    findings: list[FindingReport] = field(default_factory=list)
    unproven_leads: list[Lead] = field(default_factory=list)
    attacked_routes: list[str] = field(default_factory=list)
    attempts: int = 0
    suggested_patch: str = ""

    @property
    def title(self) -> str:
        return f"Sparring Partner: {self.verdict} - {TITLES[self.verdict]}"


def _fence(text: str, language: str = "") -> str:
    safe = text.replace("```", "'''").rstrip()
    return f"```{language}\n{safe}\n```"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def summary(report: Report) -> str:
    lines = [f"**{report.verdict}** ({report.conclusion})", ""]
    lines += [f"- {reason}" for reason in report.reasons]
    if report.attacked_routes:
        lines += ["", f"Attacked {len(report.attacked_routes)} route(s) with {report.attempts} request(s)."]
    return "\n".join(lines)


def render_comment(report: Report) -> str:
    out = [f"## {report.title}", "", summary(report), ""]
    if report.findings:
        out += [
            "| Finding | Class | Route | Oracle | Fix | Regression test |",
            "|---|---|---|---|---|---|",
        ]
        for item in report.findings:
            f = item.finding
            fix = item.status
            if item.status == "fixed":
                fix = f"verified in round {item.rounds}"
            elif item.status == "escalated":
                fix = f"escalated after {item.rounds} round(s)" if item.rounds else "escalated, no candidate fix"
            test = f"`{item.test.path}`" if item.test and item.test.ratcheted else "none"
            out.append(
                f"| {f.id} | {_cell(f.title)} ({f.cwe}) | `{_cell(f.route.key)}` | {f.proof.oracle} | {fix} | {test} |"
            )
        out += ["", "### Evidence", ""]
        for item in report.findings:
            f = item.finding
            out += [f"**{f.id}.** {_cell(f.proof.detail)}.", "", _fence(f.exploit.describe())]
            if f.variants:
                out += ["", f"Confirmed bypass variants, replayed against every patch: {len(f.variants)}."]
            if item.status != "fixed" and item.last_reason:
                out += ["", "Why it was escalated:", "", _fence(item.last_reason)]
            out.append("")
    if report.unproven_leads:
        out += ["### Static leads not proven (advisory, not blocking)", ""]
        out += [
            f"- `{lead.rule}` at `{lead.file}:{lead.line}`: {_cell(lead.message)}" for lead in report.unproven_leads
        ]
        out.append("")
    if report.suggested_patch:
        out += ["### Suggested patch", "", _fence(report.suggested_patch, "diff"), ""]
    out += [f"Policy `{report.policy}`. Attestation `{report.attestation_digest}`."]
    return "\n".join(out) + "\n"
