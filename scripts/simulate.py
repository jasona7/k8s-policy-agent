#!/usr/bin/env python3
"""
Claude Policy Agent — Offline Simulation
Runs the full detect→generate pipeline using mock data,
so you can test policy generation without a live cluster.

Usage:
    python3 simulate.py
    python3 simulate.py --all      # Generate all policies at once
    python3 simulate.py --drip     # Simulate incidents arriving over time
"""

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "agent"))
from policy_generator import generate_policy

import yaml

SCRIPT_DIR = Path(__file__).parent
CONFIG_PATH = SCRIPT_DIR.parent / "agent" / "config.yaml"
OUTPUT_DIR = SCRIPT_DIR.parent / "generated-policies"

# ─── Mock Incident Data ────────────────────────────────────
# Simulates what the scanner would find in a real cluster

MOCK_INCIDENTS = {
    "oom_no_limits": [
        {"pod": "api-server-7f8b9c-x4k2p", "container": "api", "image": "myapp/api:latest",
         "issue": "No resource limits or requests defined", "severity": "high"},
        {"pod": "worker-6d9f8c-m3j1q", "container": "worker", "image": "myapp/worker:latest",
         "issue": "No resource limits or requests defined", "severity": "high"},
        {"pod": "batch-job-4a7c2-p9r3s", "container": "batch", "image": "myapp/batch:v2",
         "issue": "No resource limits or requests defined", "severity": "high"},
        {"reason": "OOMKilled", "message": "Container api exceeded memory limit and was OOMKilled",
         "object": "Pod/api-server-7f8b9c-x4k2p", "count": 5, "timestamp": "2025-01-15T10:30:00Z"},
        {"reason": "OOMKilled", "message": "Container worker OOMKilled under load",
         "object": "Pod/worker-6d9f8c-m3j1q", "count": 3, "timestamp": "2025-01-15T14:00:00Z"},
    ],
    "privileged_containers": [
        {"pod": "debug-tools-8c3d2-k7m1", "container": "debug", "image": "busybox:1.36",
         "issue": "privileged=true; runAsUser=0 (root)", "severity": "critical"},
        {"pod": "legacy-app-3f7a9-n2p4", "container": "legacy", "image": "oldapp:v1",
         "issue": "runAsUser=0 (root); allowPrivilegeEscalation=true", "severity": "critical"},
        {"pod": "monitoring-agent-9d1c4", "container": "agent", "image": "monitor:v3",
         "issue": "privileged=true", "severity": "critical"},
        {"reason": "PrivilegeEscalation", "message": "Pod running with privileged=true",
         "object": "Pod/debug-tools-8c3d2-k7m1", "count": 1, "timestamp": "2025-01-14T08:00:00Z"},
    ],
    "latest_tag": [
        {"pod": "frontend-5b2d8-j9k3", "container": "nginx", "image": "nginx:latest",
         "issue": "Using :latest or untagged image", "severity": "medium"},
        {"pod": "cache-7f4a1-p2m6", "container": "redis", "image": "redis:latest",
         "issue": "Using :latest or untagged image", "severity": "medium"},
        {"pod": "api-server-7f8b9c-x4k2p", "container": "api", "image": "myapp/api:latest",
         "issue": "Using :latest or untagged image", "severity": "medium"},
        {"pod": "sidecar-proxy-3c8d2", "container": "proxy", "image": "envoy",
         "issue": "Using :latest or untagged image (no tag at all)", "severity": "medium"},
    ],
    "host_network": [
        {"pod": "metrics-collector-2f8a3", "issue": "hostNetwork=true", "severity": "high"},
        {"pod": "port-scanner-debug-9c1d4", "issue": "hostNetwork=true", "severity": "high"},
        {"pod": "legacy-service-7e5b2", "issue": "hostNetwork=true", "severity": "high"},
    ],
    "unapproved_registries": [
        {"pod": "test-deploy-4d2c1", "container": "app", "image": "randomuser/sketchy:v1",
         "issue": "Image from unapproved registry", "severity": "high"},
        {"pod": "vendor-tool-8f3a2", "container": "tool", "image": "untrusted-reg.io/app:v2",
         "issue": "Image from unapproved registry", "severity": "high"},
        {"pod": "dev-experiment-1c9d3", "container": "exp", "image": "my-personal-hub/test:latest",
         "issue": "Image from unapproved registry", "severity": "high"},
    ],
    "missing_labels": [
        {"deployment": "orphan-service", "missing_labels": ["team"],
         "issue": "Missing required labels: team", "severity": "medium"},
        {"deployment": "temp-deploy", "missing_labels": ["team", "app"],
         "issue": "Missing required labels: team, app", "severity": "medium"},
        {"deployment": "quick-test", "missing_labels": ["team"],
         "issue": "Missing required labels: team", "severity": "medium"},
    ],
}

# ─── Simulation ────────────────────────────────────────────

def run_simulation(mode="all"):
    with open(CONFIG_PATH) as f:
        config = yaml.safe_load(f)

    threshold = config.get("pattern_threshold", 3)
    enforcement = config.get("enforcement_action", "dryrun")

    print("╔══════════════════════════════════════════════════════╗")
    print("║  Claude Policy Agent — OFFLINE SIMULATION            ║")
    print("║  No cluster required. Uses mock incident data.       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print(f"\n  Config: threshold={threshold}, enforcement={enforcement}")
    print(f"  Output: {OUTPUT_DIR}/\n")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    all_generated = []

    if mode == "drip":
        # Simulate incidents arriving over time
        print("  === DRIP MODE: Simulating incidents arriving over time ===\n")
        accumulated = {}

        for pattern_name, incidents in MOCK_INCIDENTS.items():
            for i, incident in enumerate(incidents):
                if pattern_name not in accumulated:
                    accumulated[pattern_name] = []
                accumulated[pattern_name].append(incident)
                count = len(accumulated[pattern_name])

                print(f"  [{datetime.now().strftime('%H:%M:%S')}] "
                      f"New incident: {pattern_name} (#{count}) — "
                      f"{incident.get('issue', incident.get('message', ''))[:60]}")

                if count >= threshold:
                    print(f"\n  🔔 THRESHOLD MET for '{pattern_name}' ({count} incidents)")
                    print(f"     Generating policy...\n")

                    files = generate_policy(
                        pattern_name=pattern_name,
                        incidents=accumulated[pattern_name],
                        enforcement_action=enforcement,
                        output_dir=str(OUTPUT_DIR),
                        config=config
                    )
                    all_generated.extend(files)
                    for f in files:
                        print(f"     ✓ {Path(f).name}")
                    print()
                    break  # Move to next pattern

                time.sleep(0.5)  # Visual pacing

    else:
        # Generate all at once
        print("  === ALL MODE: Generating policies for all patterns ===\n")

        for pattern_name, incidents in MOCK_INCIDENTS.items():
            count = len(incidents)
            desc = config.get("patterns", {}).get(pattern_name, {}).get("description", pattern_name)
            print(f"  Pattern: {pattern_name}")
            print(f"    Description: {desc}")
            print(f"    Incidents: {count} (threshold: {threshold})")

            if count >= threshold:
                print(f"    → Generating policy...")
                files = generate_policy(
                    pattern_name=pattern_name,
                    incidents=incidents,
                    enforcement_action=enforcement,
                    output_dir=str(OUTPUT_DIR),
                    config=config
                )
                all_generated.extend(files)
                for f in files:
                    print(f"      ✓ {Path(f).name}")
            else:
                print(f"    → Below threshold, skipping")
            print()

    # Summary
    print(f"\n{'='*60}")
    print(f"  SIMULATION COMPLETE")
    print(f"{'='*60}")
    print(f"  Policies generated: {len(all_generated)}")
    print(f"  Output directory: {OUTPUT_DIR}/")
    print(f"\n  Files:")
    for f in sorted(all_generated):
        print(f"    {Path(f).name}")
    print(f"\n  Next steps:")
    print(f"    1. Review: cat {OUTPUT_DIR}/*-RATIONALE.md")
    print(f"    2. Apply:  kubectl apply -f {OUTPUT_DIR}/")
    print(f"    3. Audit:  kubectl get constraints -o yaml | grep -A20 violations")

if __name__ == "__main__":
    mode = "drip" if "--drip" in sys.argv else "all"
    run_simulation(mode)
