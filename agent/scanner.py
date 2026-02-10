#!/usr/bin/env python3
"""
Claude Policy Agent — Event Scanner
Scans K8s cluster events and pod specs, detects incident patterns,
and generates OPA Gatekeeper policies.
"""

import json
import subprocess
import sys
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

# ─── Configuration ─────────────────────────────────────────

SCRIPT_DIR = Path(__file__).parent
CONFIG_PATH = SCRIPT_DIR / "config.yaml"
INCIDENT_DB_PATH = SCRIPT_DIR / "incident_db.json"

def load_config():
    with open(CONFIG_PATH) as f:
        return yaml.safe_load(f)

def load_incident_db():
    if INCIDENT_DB_PATH.exists():
        with open(INCIDENT_DB_PATH) as f:
            return json.load(f)
    return {"incidents": {}, "generated_policies": [], "scan_count": 0}

def save_incident_db(db):
    with open(INCIDENT_DB_PATH, "w") as f:
        json.dump(db, f, indent=2, default=str)

# ─── Kubernetes Helpers ────────────────────────────────────

def kubectl_json(cmd: str) -> dict:
    """Run a kubectl command and return parsed JSON."""
    try:
        result = subprocess.run(
            f"kubectl {cmd} -o json",
            shell=True, capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            print(f"  [WARN] kubectl error: {result.stderr.strip()}")
            return {}
        return json.loads(result.stdout)
    except Exception as e:
        print(f"  [ERROR] kubectl failed: {e}")
        return {}

def get_events(namespace: str) -> list:
    """Get all warning events in a namespace."""
    data = kubectl_json(f"get events -n {namespace} --field-selector type=Warning")
    return data.get("items", [])

def get_pods(namespace: str) -> list:
    """Get all pods in a namespace."""
    data = kubectl_json(f"get pods -n {namespace}")
    return data.get("items", [])

def get_deployments(namespace: str) -> list:
    """Get all deployments in a namespace."""
    data = kubectl_json(f"get deployments -n {namespace}")
    return data.get("items", [])

# ─── Pattern Detection ─────────────────────────────────────

def check_no_resource_limits(pods: list) -> list:
    """Find pods without resource limits."""
    violations = []
    for pod in pods:
        pod_name = pod["metadata"]["name"]
        containers = pod.get("spec", {}).get("containers", [])
        for c in containers:
            limits = c.get("resources", {}).get("limits", {})
            requests = c.get("resources", {}).get("requests", {})
            if not limits and not requests:
                violations.append({
                    "pod": pod_name,
                    "container": c["name"],
                    "image": c.get("image", "unknown"),
                    "issue": "No resource limits or requests defined",
                    "severity": "high"
                })
    return violations

def check_privileged_or_root(pods: list) -> list:
    """Find pods running privileged or as root."""
    violations = []
    for pod in pods:
        pod_name = pod["metadata"]["name"]
        containers = pod.get("spec", {}).get("containers", [])
        for c in containers:
            sc = c.get("securityContext", {})
            pod_sc = pod.get("spec", {}).get("securityContext", {})
            issues = []
            if sc.get("privileged"):
                issues.append("privileged=true")
            if sc.get("runAsUser") == 0 or pod_sc.get("runAsUser") == 0:
                issues.append("runAsUser=0 (root)")
            if sc.get("allowPrivilegeEscalation"):
                issues.append("allowPrivilegeEscalation=true")
            if issues:
                violations.append({
                    "pod": pod_name,
                    "container": c["name"],
                    "image": c.get("image", "unknown"),
                    "issue": "; ".join(issues),
                    "severity": "critical"
                })
    return violations

def check_latest_tag(pods: list) -> list:
    """Find pods using :latest image tags."""
    violations = []
    for pod in pods:
        pod_name = pod["metadata"]["name"]
        containers = pod.get("spec", {}).get("containers", [])
        for c in containers:
            image = c.get("image", "")
            if image.endswith(":latest") or ":" not in image.split("/")[-1]:
                violations.append({
                    "pod": pod_name,
                    "container": c["name"],
                    "image": image,
                    "issue": "Using :latest or untagged image",
                    "severity": "medium"
                })
    return violations

def check_host_network(pods: list) -> list:
    """Find pods with hostNetwork enabled."""
    violations = []
    for pod in pods:
        pod_name = pod["metadata"]["name"]
        if pod.get("spec", {}).get("hostNetwork"):
            violations.append({
                "pod": pod_name,
                "issue": "hostNetwork=true",
                "severity": "high"
            })
    return violations

def check_missing_labels(deployments: list, required: list) -> list:
    """Find deployments missing required labels."""
    violations = []
    for dep in deployments:
        dep_name = dep["metadata"]["name"]
        labels = dep.get("metadata", {}).get("labels", {})
        pod_labels = dep.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {})
        all_labels = {**labels, **pod_labels}
        missing = [l for l in required if l not in all_labels]
        if missing:
            violations.append({
                "deployment": dep_name,
                "missing_labels": missing,
                "issue": f"Missing required labels: {', '.join(missing)}",
                "severity": "medium"
            })
    return violations

def check_unapproved_registries(pods: list, approved: list) -> list:
    """Find pods pulling from unapproved registries."""
    violations = []
    for pod in pods:
        pod_name = pod["metadata"]["name"]
        containers = pod.get("spec", {}).get("containers", [])
        for c in containers:
            image = c.get("image", "")
            is_approved = any(image.startswith(reg) for reg in approved)
            # Also allow simple library images like "busybox:1.36"
            if "/" not in image:
                is_approved = True  # Docker Hub official images
            if not is_approved:
                violations.append({
                    "pod": pod_name,
                    "container": c["name"],
                    "image": image,
                    "issue": f"Image from unapproved registry",
                    "severity": "high"
                })
    return violations

# ─── Event Pattern Matching ────────────────────────────────

def scan_events_for_patterns(events: list, config: dict) -> dict:
    """Match events to configured patterns."""
    event_incidents = {}
    patterns = config.get("patterns", {})

    for event in events:
        reason = event.get("reason", "")
        message = event.get("message", "")
        involved = event.get("involvedObject", {})

        for pattern_name, pattern_conf in patterns.items():
            event_reasons = pattern_conf.get("event_reasons", [])
            if reason in event_reasons:
                if pattern_name not in event_incidents:
                    event_incidents[pattern_name] = []
                event_incidents[pattern_name].append({
                    "reason": reason,
                    "message": message[:200],
                    "object": f"{involved.get('kind', '?')}/{involved.get('name', '?')}",
                    "count": event.get("count", 1),
                    "timestamp": event.get("lastTimestamp", "unknown")
                })

    return event_incidents

# ─── Main Scan Loop ────────────────────────────────────────

def run_scan(config: dict, db: dict) -> dict:
    """Execute one full scan cycle."""
    namespaces = config.get("namespaces", {}).get("watch", ["default"])
    patterns_config = config.get("patterns", {})
    threshold = config.get("pattern_threshold", 3)

    print(f"\n{'='*60}")
    print(f"  SCAN #{db['scan_count'] + 1} — {datetime.now(timezone.utc).isoformat()}")
    print(f"{'='*60}")

    all_violations = {}

    for ns in namespaces:
        print(f"\n  Scanning namespace: {ns}")

        # Collect cluster data
        events = get_events(ns)
        pods = get_pods(ns)
        deployments = get_deployments(ns)

        print(f"    Found {len(events)} warning events, {len(pods)} pods, {len(deployments)} deployments")

        # Run pod/deployment spec checks
        checks = {
            "oom_no_limits": check_no_resource_limits(pods),
            "privileged_containers": check_privileged_or_root(pods),
            "latest_tag": check_latest_tag(pods),
            "host_network": check_host_network(pods),
            "unapproved_registries": check_unapproved_registries(
                pods,
                patterns_config.get("unapproved_registries", {}).get("approved_registries", [])
            ),
            "missing_labels": check_missing_labels(
                deployments,
                patterns_config.get("missing_labels", {}).get("required_labels", ["team", "app"])
            ),
        }

        # Run event pattern matching
        event_patterns = scan_events_for_patterns(events, config)

        # Merge results
        for pattern_name, violations in checks.items():
            if violations:
                if pattern_name not in all_violations:
                    all_violations[pattern_name] = []
                all_violations[pattern_name].extend(violations)

        for pattern_name, events_matched in event_patterns.items():
            if pattern_name not in all_violations:
                all_violations[pattern_name] = []
            all_violations[pattern_name].extend(events_matched)

    # Update incident database
    for pattern_name, violations in all_violations.items():
        if pattern_name not in db["incidents"]:
            db["incidents"][pattern_name] = {
                "first_seen": datetime.now(timezone.utc).isoformat(),
                "occurrences": [],
                "total_count": 0,
                "policy_generated": False
            }

        entry = db["incidents"][pattern_name]
        entry["occurrences"].extend(violations)
        entry["total_count"] = len(entry["occurrences"])
        entry["last_seen"] = datetime.now(timezone.utc).isoformat()

    # Print summary
    print(f"\n  {'─'*50}")
    print(f"  INCIDENT PATTERN SUMMARY")
    print(f"  {'─'*50}")

    for pattern_name, entry in db["incidents"].items():
        status = "✓ POLICY GENERATED" if entry["policy_generated"] else "⚠ PENDING"
        trigger = "→ THRESHOLD MET" if entry["total_count"] >= threshold and not entry["policy_generated"] else ""
        desc = patterns_config.get(pattern_name, {}).get("description", pattern_name)
        print(f"    [{entry['total_count']:3d}] {desc}")
        print(f"          Status: {status} {trigger}")

    db["scan_count"] += 1
    return all_violations

def main():
    print("╔══════════════════════════════════════════════════╗")
    print("║  Claude K8s Policy Agent — Event Scanner         ║")
    print("╚══════════════════════════════════════════════════╝")

    config = load_config()
    db = load_incident_db()

    mode = sys.argv[1] if len(sys.argv) > 1 else "once"

    if mode == "watch":
        interval = config.get("scan_interval_seconds", 30)
        print(f"Running in watch mode (interval: {interval}s)")
        print("Press Ctrl+C to stop.\n")
        try:
            while True:
                violations = run_scan(config, db)
                check_and_generate_policies(config, db)
                save_incident_db(db)
                print(f"\n  Next scan in {interval}s...")
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\n\nStopped.")
            save_incident_db(db)
    else:
        violations = run_scan(config, db)
        check_and_generate_policies(config, db)
        save_incident_db(db)

    print(f"\n  Incident database saved to: {INCIDENT_DB_PATH}")

def check_and_generate_policies(config: dict, db: dict):
    """Check if any patterns have hit threshold and generate policies."""
    threshold = config.get("pattern_threshold", 3)
    enforcement = config.get("enforcement_action", "dryrun")
    output_dir = Path(SCRIPT_DIR).parent / "generated-policies"
    output_dir.mkdir(exist_ok=True)

    from policy_generator import generate_policy

    for pattern_name, entry in db["incidents"].items():
        if entry["total_count"] >= threshold and not entry["policy_generated"]:
            print(f"\n  🔔 THRESHOLD MET for '{pattern_name}' ({entry['total_count']} incidents)")
            print(f"     Generating Gatekeeper policy...")

            policy_files = generate_policy(
                pattern_name=pattern_name,
                incidents=entry["occurrences"][:10],  # Sample for context
                enforcement_action=enforcement,
                output_dir=str(output_dir),
                config=config
            )

            entry["policy_generated"] = True
            entry["policy_files"] = policy_files
            entry["policy_generated_at"] = datetime.now(timezone.utc).isoformat()
            db["generated_policies"].append({
                "pattern": pattern_name,
                "files": policy_files,
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

            print(f"     ✓ Policy written to: {', '.join(policy_files)}")


if __name__ == "__main__":
    main()
