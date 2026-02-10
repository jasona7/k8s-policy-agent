# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

K8s Policy Agent POC: a Claude-powered agent that scans a K3s cluster for incident patterns (OOMKills, privileged containers, unapproved registries, etc.) and automatically generates OPA Gatekeeper `ConstraintTemplate` + `Constraint` YAML policies when a configurable threshold is met. All generated policies land in `generated-policies/` for human review before applying.

## Architecture

The system has two major pipelines:

1. **Cluster Setup + Event Injection** (`scripts/01-04`): Installs K3s, deploys Gatekeeper, applies intentionally misconfigured manifests, and injects synthetic K8s Warning events to simulate real incident accumulation.

2. **Agent Scan + Policy Generation** (`agent/`): The scanner polls namespaces via `kubectl` for Warning events and inspects pod/deployment specs. Violations are accumulated in `agent/incident_db.json`. When a pattern crosses the threshold (default: 3), `policy_generator.py` emits a ConstraintTemplate YAML, Constraint YAML, and rationale markdown.

Key data flow:
```
kubectl get events/pods/deployments → scanner.py (pattern detection)
    → incident_db.json (accumulation)
    → policy_generator.py (Rego templates + constraint YAML)
    → generated-policies/
```

The scanner can run in `once` mode (single scan) or `watch` mode (continuous loop at `scan_interval_seconds`). Policy generation uses hardcoded Rego templates in `POLICY_TEMPLATES` dict (not yet wired to Claude API for dynamic Rego generation, despite config having `claude_api` settings).

## Commands

### Full cluster setup (sequential)
```bash
./scripts/01-install-k3s.sh        # Install K3s, create mock-workloads namespace
./scripts/02-install-gatekeeper.sh  # Install Gatekeeper v3.15, speed up audit interval
./scripts/03-deploy-mock-workloads.sh  # Apply bad manifests from manifests/
./scripts/04-inject-mock-events.sh  # Inject synthetic Warning events
```

### Run the agent
```bash
./scripts/05-run-agent-scan.sh          # Single scan (default)
./scripts/05-run-agent-scan.sh watch    # Continuous monitoring
```

### Offline simulation (no cluster needed)
```bash
python3 scripts/simulate.py         # Generate all policies from mock data
python3 scripts/simulate.py --drip  # Simulate incidents arriving over time
```

### Python dependency
The only runtime dependency is `pyyaml`. The run script installs it via pip automatically.

## Key Files

- `agent/config.yaml` — Pattern definitions, thresholds, namespace filters, enforcement mode
- `agent/scanner.py` — Event polling, pod/deployment inspection, all 6 violation check functions, main scan loop, threshold-triggered policy generation
- `agent/policy_generator.py` — `POLICY_TEMPLATES` dict mapping pattern names to Rego source + constraint config; `generate_policy()` writes 3 files per pattern
- `agent/incident_db.json` — Runtime state (created by scanner, tracks occurrences and which policies have been generated)
- `scripts/simulate.py` — Offline simulation with `MOCK_INCIDENTS` dict; imports `policy_generator` directly
- `manifests/` — 4 YAML files with intentionally misconfigured deployments (no limits, privileged, bad registries, missing labels, host network, latest tags)

## Detected Patterns

Six violation patterns, each with a corresponding Rego template in `policy_generator.py`:

| Pattern Key | Check Function | Rego CRD |
|---|---|---|
| `oom_no_limits` | `check_no_resource_limits` | `K8sRequiredResources` |
| `privileged_containers` | `check_privileged_or_root` | `K8sBlockPrivileged` |
| `latest_tag` | `check_latest_tag` | `K8sDisallowLatestTag` |
| `host_network` | `check_host_network` | `K8sBlockHostNetwork` |
| `unapproved_registries` | `check_unapproved_registries` | `K8sAllowedRegistries` |
| `missing_labels` | `check_missing_labels` | `K8sRequiredLabels` |

## Design Notes

- `scanner.py` shells out to `kubectl` via `subprocess.run` — no Python K8s client library
- `policy_generator.py` is imported by both `scanner.py` (via relative import `from policy_generator import generate_policy`) and `simulate.py` (via `sys.path` manipulation). Working directory matters.
- The `config.yaml` has `claude_api` settings but nothing in the codebase actually calls the Anthropic API yet — policy generation is purely template-based
- `enforcement_action` defaults to `dryrun`; the generated Constraint YAML includes this value so policies can be promoted to `deny` after validation
- `generated-policies/` is the output directory; it is gitignored-style (empty on clone)
