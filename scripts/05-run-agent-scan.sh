#!/bin/bash
set -euo pipefail

echo "=== Running Claude Policy Agent ==="

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_DIR="${SCRIPT_DIR}/../agent"

# Install Python dependencies
pip install pyyaml --quiet --break-system-packages 2>/dev/null || pip install pyyaml --quiet

# Check kubectl access
if ! kubectl cluster-info &>/dev/null; then
    echo "ERROR: Cannot reach Kubernetes cluster. Is K3s running?"
    exit 1
fi

MODE="${1:-once}"

echo "Mode: ${MODE}"
echo "  once  = single scan (default)"
echo "  watch = continuous monitoring"
echo ""

cd "${AGENT_DIR}"

if [ "$MODE" = "watch" ]; then
    python3 scanner.py watch
else
    python3 scanner.py once
fi

echo ""
echo "=== Generated Policies ==="
POLICY_DIR="${SCRIPT_DIR}/../generated-policies"
if [ -d "$POLICY_DIR" ] && [ "$(ls -A $POLICY_DIR 2>/dev/null)" ]; then
    ls -la "$POLICY_DIR"/
    echo ""
    echo "To apply in dryrun mode:"
    echo "  kubectl apply -f ${POLICY_DIR}/"
    echo ""
    echo "To review rationale:"
    echo "  cat ${POLICY_DIR}/*-RATIONALE.md"
else
    echo "No policies generated yet (patterns may not have met threshold)."
    echo "Run the event injector first: ./scripts/04-inject-mock-events.sh"
fi
