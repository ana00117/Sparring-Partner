from pathlib import Path

from sparring.domain.manifest import Manifest
from sparring.domain.model import Finding, RegressionTest

from .runner import run_pytest
from .templates import ExploitTemplate, PytestRegression


class Ratchet:
    """Saves a proven exploit as a test in the repo's own framework, and only counts it if it fails on the
    vulnerable code and passes on the patched code."""

    def __init__(self, template: ExploitTemplate | None = None, timeout: float = 120.0):
        self.template = template or PytestRegression()
        self._timeout = timeout

    async def synthesize(self, finding: Finding, manifest: Manifest, vulnerable: Path, patched: Path) -> RegressionTest:
        source = self.template.render(finding, manifest)
        relative = self.template.path(finding, manifest)
        for root in (vulnerable, patched):
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(source)
        before = await run_pytest(vulnerable, relative, self._timeout)
        after = await run_pytest(patched, relative, self._timeout)
        return RegressionTest(
            finding_id=finding.id,
            path=relative,
            framework=self.template.framework,
            source=source,
            failed_before=before.failed,
            passed_after=after.passed,
        )
