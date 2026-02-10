#!/bin/bash
set -euo pipefail

echo "=== Deploying Intentionally Misconfigured Workloads ==="
echo "These will generate the incident patterns the agent detects."
echo ""

# Apply all bad manifests
kubectl apply -f manifests/

echo ""
echo "✓ Mock workloads deployed. These include:"
echo "  - no-limits-app:     No resource limits (will OOMKill)"
echo "  - privileged-app:    Runs as root with privileged=true"
echo "  - bad-registry-app:  Pulls from unapproved registries"
echo "  - no-labels-app:     Missing required ownership labels"
echo "  - latest-tag-app:    Uses :latest image tag"
echo "  - host-network-app:  Uses host network access"
echo ""
echo "Run 'kubectl get pods -n mock-workloads' to see them."
