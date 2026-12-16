package sparring.gate

import rego.v1

policy_version := "2026.12.1"

verdict := "INCONCLUSIVE" if {
	input.bout.status == "inconclusive"
} else := "BLOCKED" if {
	some finding in input.findings
	not verified(finding)
} else := "FIXED" if {
	count(input.findings) > 0
} else := "INCONCLUSIVE" if {
	input.bout.coverage == "partial"
} else := "PASS"

verified(finding) if {
	finding.status == "fixed"
	ratchet_satisfied(finding)
}

ratchet_satisfied(_) if not input.config.require_ratchet

ratchet_satisfied(finding) if finding.ratcheted

auto_commit_allowed if {
	input.config.auto_commit
	input.bout.author_kind != "agent"
}

conclusion := "success" if verdict == "PASS"

conclusion := "success" if {
	verdict == "FIXED"
	auto_commit_allowed
}

conclusion := "action_required" if {
	verdict == "FIXED"
	not auto_commit_allowed
}

conclusion := "failure" if verdict == "BLOCKED"

conclusion := "neutral" if {
	verdict == "INCONCLUSIVE"
	input.config.fail_mode == "open"
}

conclusion := "failure" if {
	verdict == "INCONCLUSIVE"
	input.config.fail_mode != "open"
}

reasons contains "Recon found no attack surface in this diff." if input.bout.skipped

reasons contains "No exploit was proven within budget." if {
	verdict == "PASS"
	not input.bout.skipped
}

reasons contains "The request budget ran out before every hypothesis was attacked." if {
	input.bout.coverage == "partial"
}

reasons contains "The bout did not finish." if input.bout.status == "inconclusive"

reasons contains msg if {
	some finding in input.findings
	finding.status != "fixed"
	msg := sprintf("%s is proven and has no verified fix.", [finding.id])
}

reasons contains msg if {
	some finding in input.findings
	finding.status == "fixed"
	not ratchet_satisfied(finding)
	msg := sprintf("%s is fixed, but its regression test did not fail before and pass after the patch.", [finding.id])
}

reasons contains msg if {
	some finding in input.findings
	verified(finding)
	msg := sprintf("%s is proven, patched, re-attacked and saved as a regression test.", [finding.id])
}

reasons contains "Agent-authored PR, so a human must accept the patch." if {
	verdict == "FIXED"
	input.config.auto_commit
	input.bout.author_kind == "agent"
}

decision := {
	"verdict": verdict,
	"conclusion": conclusion,
	"reasons": sort(reasons),
}
