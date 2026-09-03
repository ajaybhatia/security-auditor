#!/usr/bin/env bash
set -euo pipefail
root="${1:-.}"
day="$(date +%Y-%m-%d)"
dir="${root%/}/audit/${day}"
mkdir -p "$dir"
printf '%s\n' "${dir}/security-audit-report.md"
