#!/bin/bash
set -euo pipefail

echo "=== Mock Event Injector ==="
echo "Injecting synthetic Kubernetes events to accelerate incident pattern detection."
echo "In production, these would accumulate over days/weeks. Here we compress time."
echo ""

NAMESPACE="mock-workloads"

# ──────────────────────────────────────────────────────
# Pattern 1: OOMKilled events (no resource limits)
# ──────────────────────────────────────────────────────
echo "[Pattern 1] Injecting OOMKilled events..."

for i in 1 2 3 4 5; do
    # Create short-lived pods that will OOMKill
    cat <<EOF | kubectl apply -f - 2>/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: oom-victim-${i}
  namespace: ${NAMESPACE}
  labels:
    injected: "true"
    pattern: "oom-no-limits"
spec:
  restartPolicy: Never
  containers:
    - name: oom-trigger
      image: polinux/stress:latest
      command: ["stress"]
      args: ["--vm", "1", "--vm-bytes", "512M", "--timeout", "10s"]
      # No limits — will get OOMKilled if node is constrained
EOF
    sleep 2
done

# Also create synthetic events directly for pods that "already crashed"
for i in 1 2 3; do
    kubectl -n ${NAMESPACE} create -f - <<EOF 2>/dev/null || true
apiVersion: v1
kind: Event
metadata:
  name: oom-event-${i}-$(date +%s)
  namespace: ${NAMESPACE}
involvedObject:
  kind: Pod
  name: no-limits-app-fake-${i}
  namespace: ${NAMESPACE}
reason: OOMKilled
message: "Container memory-hog exceeded memory limit and was OOMKilled. No resource limits were set."
type: Warning
count: ${i}
firstTimestamp: "$(date -u -d "-${i} hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)"
lastTimestamp: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
source:
  component: kubelet
EOF
done

echo "  ✓ Injected 5 OOM pods + 3 synthetic OOMKilled events"

# ──────────────────────────────────────────────────────
# Pattern 2: Privilege escalation attempts
# ──────────────────────────────────────────────────────
echo "[Pattern 2] Injecting privilege escalation events..."

for i in 1 2 3 4; do
    kubectl -n ${NAMESPACE} create -f - <<EOF 2>/dev/null || true
apiVersion: v1
kind: Event
metadata:
  name: priv-escalation-${i}-$(date +%s)
  namespace: ${NAMESPACE}
involvedObject:
  kind: Pod
  name: privileged-app-${i}
  namespace: ${NAMESPACE}
reason: PrivilegeEscalation
message: "Pod running with privileged=true and runAsUser=0. Container has full host access."
type: Warning
count: $((i * 2))
firstTimestamp: "$(date -u -d "-${i} hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)"
lastTimestamp: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
source:
  component: policy-scanner
EOF
done

echo "  ✓ Injected 4 privilege escalation events"

# ──────────────────────────────────────────────────────
# Pattern 3: Image pull failures from bad registries
# ──────────────────────────────────────────────────────
echo "[Pattern 3] Injecting image pull failure events..."

BAD_IMAGES=("randomuser123/malware:latest" "untrusted-reg.io/app:v1" "docker.io/sketchy/tool:latest")
for i in "${!BAD_IMAGES[@]}"; do
    idx=$((i + 1))
    kubectl -n ${NAMESPACE} create -f - <<EOF 2>/dev/null || true
apiVersion: v1
kind: Event
metadata:
  name: bad-pull-${idx}-$(date +%s)
  namespace: ${NAMESPACE}
involvedObject:
  kind: Pod
  name: bad-registry-pod-${idx}
  namespace: ${NAMESPACE}
reason: Failed
message: "Failed to pull image \"${BAD_IMAGES[$i]}\": rpc error: unauthorized or image not found"
type: Warning
count: ${idx}
firstTimestamp: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
lastTimestamp: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
source:
  component: kubelet
EOF
done

echo "  ✓ Injected 3 image pull failure events"

# ──────────────────────────────────────────────────────
# Pattern 4: Deploy pods with :latest tag (creates real events)
# ──────────────────────────────────────────────────────
echo "[Pattern 4] Deploying additional :latest tag pods..."

for i in 1 2 3; do
    cat <<EOF | kubectl apply -f - 2>/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: latest-offender-${i}
  namespace: ${NAMESPACE}
  labels:
    injected: "true"
    pattern: "latest-tag"
spec:
  restartPolicy: Never
  containers:
    - name: latest-container
      image: busybox:latest
      command: ["sh", "-c", "echo 'I use latest tag' && sleep 30"]
      resources:
        limits:
          memory: "32Mi"
          cpu: "50m"
EOF
done

echo "  ✓ Deployed 3 pods using :latest tag"

# ──────────────────────────────────────────────────────
# Pattern 5: Host network pods
# ──────────────────────────────────────────────────────
echo "[Pattern 5] Injecting host network access events..."

for i in 1 2 3; do
    kubectl -n ${NAMESPACE} create -f - <<EOF 2>/dev/null || true
apiVersion: v1
kind: Event
metadata:
  name: host-net-${i}-$(date +%s)
  namespace: ${NAMESPACE}
involvedObject:
  kind: Pod
  name: host-network-pod-${i}
  namespace: ${NAMESPACE}
reason: HostNetworkAccess
message: "Pod created with hostNetwork=true. This exposes the pod to the host network stack."
type: Warning
count: ${i}
firstTimestamp: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
lastTimestamp: "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
source:
  component: policy-scanner
EOF
done

echo "  ✓ Injected 3 host network events"

echo ""
echo "=== Event Injection Complete ==="
echo ""
echo "Summary of injected patterns:"
echo "  OOMKilled (no limits):       8 events"
echo "  Privilege escalation:        4 events"
echo "  Bad image registry:          3 events"
echo "  :latest tag usage:           3 pods + existing deployments"
echo "  Host network access:         3 events"
echo ""
echo "Run the agent scanner now: ./scripts/05-run-agent-scan.sh"
