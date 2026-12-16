"""Human-readable lines for the bout timeline, shared by the CLI and the Streamlit fight card."""

from dataclasses import dataclass

from sparring.eventstore.store import StoredEvent

RED, BLUE, REFEREE, SYSTEM = "red", "blue", "referee", "system"


@dataclass(frozen=True)
class Entry:
    corner: str
    title: str
    detail: str = ""
    highlight: bool = False


def describe(record: StoredEvent) -> Entry:
    d = record.data
    match record.name:
        case "BoutRequested":
            kind = "a coding agent" if d["author_kind"] == "agent" else "a human"
            return Entry(SYSTEM, f"PR #{d['pr_number']} by {d['author']} ({kind})", d["title"])
        case "ReconCompleted":
            if d["skipped"]:
                return Entry(SYSTEM, "Recon: nothing to attack", d["reason"])
            routes = ", ".join(f"{r['method']} {r['path']}" for r in d["routes"])
            detail = f"{len(d['hypotheses'])} hypotheses, {len(d['leads'])} static leads. Routes: {routes}"
            return Entry(SYSTEM, f"Recon: {len(d['routes'])} reachable route(s)", detail)
        case "SandboxReady":
            return Entry(
                SYSTEM, f"Sandbox {d['sandbox_id']} up", f"{d['purpose']}, {d['runtime']}, egress {d['egress']}"
            )
        case "AttackAttempted":
            request = d["request"]
            query = "&".join(f"{k}={v}" for k, v in request["query"].items())
            target = f"{request['path']}?{query}" if query else request["path"]
            outcome = f"rejected by the gateway: {d['rejected']}" if d["rejected"] else str(d["status"])
            label = "" if request["source"] == "library" else f" [{request['source']}]"
            return Entry(RED, f"{request['method']} {target} as {request['identity']}{label}", outcome)
        case "ExploitConfirmed":
            f = d["finding"]
            title = f"EXPLOIT CONFIRMED {f['id']}: {f['title']} ({f['cwe']})"
            detail = (
                f"{f['route']['method']} {f['route']['path']}. {f['proof']['detail']}. Oracle: {f['proof']['oracle']}"
            )
            return Entry(REFEREE, title, detail, highlight=True)
        case "AttackRoundCompleted":
            return Entry(RED, f"Attack round over: {d['confirmed']} proven", f"{d['attempts']} requests sent")
        case "PatchProposed":
            p = d["patch"]
            return Entry(BLUE, f"{p['finding_id']} round {p['round']}: {p['approach']}", p["author"])
        case "PatchRejected":
            return Entry(
                REFEREE, f"{d['finding_id']} patch rejected at {d['failed_step']}", d["reason"], highlight=True
            )
        case "PatchVerified":
            passed = ", ".join(s["step"] for s in d["steps"])
            return Entry(REFEREE, f"{d['finding_id']} patch verified in round {d['round']}", passed, highlight=True)
        case "FindingEscalated":
            return Entry(REFEREE, f"{d['finding_id']} escalated to a human", d["reason"], highlight=True)
        case "RegressionTestSynthesized":
            t = d["test"]
            state = (
                "fails before the patch, passes after"
                if t["failed_before"] and t["passed_after"]
                else "did not ratchet"
            )
            return Entry(BLUE, f"Ratchet: {t['path']}", state)
        case "AgentCallRecorded":
            tokens = d["input_tokens"] + d["output_tokens"]
            return Entry(SYSTEM, f"Claude: {d['purpose']}", f"{d['outcome']}, {tokens} tokens")
        case "VerdictIssued":
            return Entry(REFEREE, f"VERDICT {d['verdict']} ({d['conclusion']})", " ".join(d["reasons"]), highlight=True)
        case "SandboxTornDown":
            return Entry(SYSTEM, f"Sandbox {d['sandbox_id']} torn down", d["reason"])
        case "BoutCompensated":
            return Entry(SYSTEM, f"Compensated after a failure in {d['failed_step']}", d["reason"], highlight=True)
        case "BoutCancelled":
            return Entry(SYSTEM, "Bout cancelled", d["reason"], highlight=True)
    return Entry(SYSTEM, record.name)
