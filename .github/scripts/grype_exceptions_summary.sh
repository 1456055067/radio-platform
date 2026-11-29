#!/usr/bin/env bash
# Print the active Grype exceptions in .github/grype.yaml as Markdown, for
# $GITHUB_STEP_SUMMARY. Every Grype run (report and gate) applies that file,
# so an accepted exception never appears in SARIF or code scanning; this keeps
# it visible on every CI and weekly run. check_pins.py rule G1 enforces the
# file's format (one `- vulnerability:` per entry, `# Reason:`, `# Review-by:`).
# NIST 800-53 Rev5: RA-5, SI-2 (accepted risks stay visible).
set -euo pipefail
f=.github/grype.yaml
echo "### Active Grype exceptions ($f)"
echo
if grep -Eq '^[[:space:]]*-[[:space:]]+vulnerability:' "$f"; then
  # An indented code block, not a fence: no text in the file can close it
  # (G1 also rejects backticks in exception comments).
  grep -E '^[[:space:]]*(#[[:space:]]*(Reason|Review-by):|-[[:space:]]+vulnerability:|name:)' "$f" | sed 's/^/    /'
else
  echo "None: Grype reports every finding."
fi
