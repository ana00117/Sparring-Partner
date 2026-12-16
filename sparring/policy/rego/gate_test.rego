package sparring.gate_test

import rego.v1

import data.sparring.gate

config := {"fail_mode": "closed", "auto_commit": false, "require_ratchet": true}

bout := {"status": "completed", "coverage": "complete", "author_kind": "human", "skipped": false}

fixed := {"id": "F1", "status": "fixed", "ratcheted": true}

test_clean_bout_passes if {
	decision := gate.decision with input as {"bout": bout, "findings": [], "config": config}
	decision.verdict == "PASS"
	decision.conclusion == "success"
}

test_verified_fix_needs_a_human if {
	decision := gate.decision with input as {"bout": bout, "findings": [fixed], "config": config}
	decision.verdict == "FIXED"
	decision.conclusion == "action_required"
}

test_auto_commit_for_humans_only if {
	auto := object.union(config, {"auto_commit": true})
	human := gate.decision with input as {"bout": bout, "findings": [fixed], "config": auto}
	human.conclusion == "success"
	agent_bout := object.union(bout, {"author_kind": "agent"})
	agent := gate.decision with input as {"bout": agent_bout, "findings": [fixed], "config": auto}
	agent.conclusion == "action_required"
}

test_escalated_finding_blocks if {
	escalated := {"id": "F2", "status": "escalated", "ratcheted": false}
	decision := gate.decision with input as {"bout": bout, "findings": [fixed, escalated], "config": config}
	decision.verdict == "BLOCKED"
	decision.conclusion == "failure"
}

test_missing_ratchet_blocks if {
	unratcheted := object.union(fixed, {"ratcheted": false})
	decision := gate.decision with input as {"bout": bout, "findings": [unratcheted], "config": config}
	decision.verdict == "BLOCKED"
}

test_missing_ratchet_allowed_when_not_required if {
	unratcheted := object.union(fixed, {"ratcheted": false})
	relaxed := object.union(config, {"require_ratchet": false})
	decision := gate.decision with input as {"bout": bout, "findings": [unratcheted], "config": relaxed}
	decision.verdict == "FIXED"
}

test_unfinished_bout_fails_closed if {
	broken := object.union(bout, {"status": "inconclusive"})
	decision := gate.decision with input as {"bout": broken, "findings": [], "config": config}
	decision.verdict == "INCONCLUSIVE"
	decision.conclusion == "failure"
}

test_unfinished_bout_can_fail_open if {
	broken := object.union(bout, {"status": "inconclusive"})
	open := object.union(config, {"fail_mode": "open"})
	decision := gate.decision with input as {"bout": broken, "findings": [], "config": open}
	decision.conclusion == "neutral"
}

test_partial_coverage_without_findings_is_inconclusive if {
	partial := object.union(bout, {"coverage": "partial"})
	decision := gate.decision with input as {"bout": partial, "findings": [], "config": config}
	decision.verdict == "INCONCLUSIVE"
}
