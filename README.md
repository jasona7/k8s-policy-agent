# K8s Policy Agent POC — Claude + OPA Gatekeeper

A proof-of-concept that demonstrates a Claude agent detecting incident patterns
in a K3s cluster and automatically generating OPA Gatekeeper policies to prevent
recurrence.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│  K3s Cluster                                        │
│  ├── Gatekeeper (admission controller)              │
│  ├── Mock Workloads (intentionally misconfigured)    │
│  └── Event Generator (injects realistic incidents)   │
├─────────────────────────────────────────────────────┤
│  Claude Policy Agent                                │
│  ├── Event Scanner — polls cluster events + audit    │
│  ├── Pattern Detector — correlates recurring issues  │
│  ├── Policy Generator — writes Rego + constraints    │
│  └── PR/Report Output — generated-policies/          │
└─────────────────────────────────────────────────────┘
```

## Prerequisites

- Linux host (Ubuntu 22.04+ recommended)
- curl, bash
- 2GB+ RAM free
- Port 6443 available

## Quick Start

```bash
# 1. Install K3s (lightweight K8s)
./scripts/01-install-k3s.sh

# 2. Install OPA Gatekeeper
./scripts/02-install-gatekeeper.sh

# 3. Deploy intentionally misconfigured workloads
./scripts/03-deploy-mock-workloads.sh

# 4. Start the mock event injector (accelerates incident patterns)
./scripts/04-inject-mock-events.sh

# 5. Run the Claude policy agent scanner
./scripts/05-run-agent-scan.sh

# 6. Review generated policies
ls generated-policies/
```

## What the POC Demonstrates

### Mock Incident Patterns (injected automatically)

1. **No Resource Limits** — Pods deployed without memory/cpu limits that OOMKill
2. **Privileged Containers** — Pods running as root / privileged mode
3. **Unapproved Image Registries** — Pulls from random Docker Hub images
4. **Missing Labels** — Deployments without required ownership labels
5. **Latest Tag Usage** — Images pinned to :latest instead of versioned tags
6. **Host Network Access** — Pods binding to host network unnecessarily

### Agent Detection → Policy Generation Flow

The agent scans cluster events on an interval, accumulates incidents into a
pattern database (JSON), and when a pattern threshold is met (default: 3
occurrences), generates:

- A `ConstraintTemplate` (Rego policy logic)
- A `Constraint` resource (enforcement configuration)
- A human-readable summary explaining the rationale

All output lands in `generated-policies/` for human review before applying.

## Configuration

Edit `agent/config.yaml`:

```yaml
scan_interval_seconds: 30      # How often to scan (set low for POC)
pattern_threshold: 3           # Incidents before generating a policy
enforcement_action: dryrun     # Start in dryrun, promote to deny
namespaces:
  watch: ["default", "mock-workloads"]
  exclude: ["kube-system", "gatekeeper-system"]
```

## Directory Structure

```
├── scripts/                  # Setup and orchestration scripts
├── mock-events/              # Mock event definitions and injectors
├── policies/
│   ├── templates/            # Base ConstraintTemplate examples
│   └── constraints/          # Base Constraint examples
├── agent/                    # Claude policy agent code
│   ├── config.yaml           # Agent configuration
│   ├── scanner.py            # Event scanning + pattern detection
│   ├── policy_generator.py   # Rego/constraint generation
│   └── incident_db.json      # Accumulated incident patterns (runtime-generated)
├── manifests/                # Intentionally bad K8s manifests
└── generated-policies/       # OUTPUT: Agent-generated policies
```
