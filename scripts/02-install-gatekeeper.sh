#!/bin/bash
set -euo pipefail

echo "=== Installing OPA Gatekeeper ==="

# Install Gatekeeper via static manifest (v3.15)
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/v3.15.0/deploy/gatekeeper.yaml

echo "Waiting for Gatekeeper to be ready..."
kubectl -n gatekeeper-system wait --for=condition=Ready pod -l control-plane=controller-manager --timeout=120s
kubectl -n gatekeeper-system wait --for=condition=Ready pod -l control-plane=audit-controller --timeout=120s

echo "✓ Gatekeeper installed"
kubectl -n gatekeeper-system get pods

echo ""
echo "=== Enabling Gatekeeper Audit ==="
# Gatekeeper audit runs by default every 60s — we speed it up for POC
kubectl -n gatekeeper-system patch deployment gatekeeper-audit \
    --type='json' \
    -p='[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--audit-interval=15"}]' \
    2>/dev/null || echo "(audit interval patch skipped — may already be set)"

echo "✓ Gatekeeper audit interval set to 15s for POC"
