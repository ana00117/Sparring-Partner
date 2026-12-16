#!/bin/sh
# Regenerates docs/evidence: test results, Rego tests, lint, the benchmark and one full demo bout.
# Run from the repository root with the virtualenv active. Uses the offline agents so results are reproducible.
set -eu

out=docs/evidence
data=.sparring-evidence
rm -rf "$data" "$out/pr41" "$out/rego-tests.txt"
mkdir -p "$out/pr41"
export SPARRING_LLM=off NO_COLOR=1

{
    echo "Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -sm), $(python --version)"
    echo
    python -m pytest -o addopts="-p no:cacheprovider" -v --durations=10
} > "$out/test-results.txt" 2>&1

if command -v opa > /dev/null || [ -n "${SPARRING_OPA:-}" ]; then
    "${SPARRING_OPA:-opa}" test sparring/policy/rego -v > "$out/rego-tests.txt" 2>&1
fi

{
    ruff check .
    ruff format --check .
} > "$out/lint.txt" 2>&1

{
    echo "Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -sm), $(python -c 'import os; print(os.cpu_count())') CPUs, $(python --version)"
    echo
    sparring bench --data "$data" --json "$out/bench.json"
} > "$out/bench.txt" 2>&1
rm -rf "$data"

sparring demo 01-agent-search --data "$data" --plain > "$out/demo-01-agent-search.txt" 2>&1
cp "$data"/out/local-invoicely-pr41/comment.md \
   "$data"/out/local-invoicely-pr41/suggested.patch \
   "$data"/out/local-invoicely-pr41/attestation.json \
   "$data"/out/local-invoicely-pr41/attestation.pub.pem \
   "$data"/out/local-invoicely-pr41/replay_f1.sh \
   "$data"/out/local-invoicely-pr41/events.jsonl \
   "$out/pr41/"
cp "$data"/out/local-invoicely-pr41/regression/*.py "$out/pr41/"
sparring verify-attestation "$out/pr41/attestation.json" --key "$out/pr41/attestation.pub.pem" \
    > "$out/attestation-check.txt"
sparring audit --data "$data" >> "$out/attestation-check.txt"
rm -rf "$data"
echo "Evidence written to $out"
