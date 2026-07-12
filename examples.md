# Examples — FLUX Registry

> Installing, running, and managing agent policies with the FLUX registry.

## Example 1: Install and Run a Thermostat Policy

The simplest workflow — install a pre-built policy and execute it.

```bash
# Browse what's available
$ flux list --remote
deadband-controller   Thermostat with hysteresis
budget-tracker        Conservation budget enforcement
rate-limiter          Token bucket rate limiting
security-scanner      Basic vulnerability detection

# Install the thermostat policy
$ flux install deadband-controller
✓ Installed deadband-controller v0.1.0

# Run it with input
$ flux run deadband-controller --input temperature=72
action=idle

$ flux run deadband-controller --input temperature=80
action=cool

$ flux run deadband-controller --input temperature=60
action=heat
```

## Example 2: Budget Tracker for Cost Management

Track spending against a conservation budget.

```bash
# Install the budget policy
$ flux install budget-tracker
✓ Installed budget-tracker v0.1.0

# Check if we can spend more
$ flux run budget-tracker --input cost=50 --input budget=1000
remaining=950
status=ok

# Approaching the limit
$ flux run budget-tracker --input cost=950 --input budget=1000
remaining=50
status=ok

# Exceed budget
$ flux run budget-tracker --input cost=100 --input budget=50
remaining=0
status=exceeded
```

## Example 3: Rate Limiting API Calls

Use the rate-limiter policy to enforce token-bucket limits.

```bash
$ flux install rate-limiter
✓ Installed rate-limiter v0.1.0

# Normal request — allowed
$ flux run rate-limiter --input tokens=100 --input cost=1
remaining=99
allowed=allowed

# Burst exhaustion
$ flux run rate-limiter --input tokens=1 --input cost=5
remaining=0
allowed=denied
```

## Example 4: Security Scanning Pipeline

Chain the security-scanner policy into a CI pipeline.

```bash
$ flux install security-scanner
✓ Installed security-scanner v0.1.0

# Scan a value against a threshold
$ flux run security-scanner --input value=0.3 --input threshold=0.7
verdict=safe
severity=none

# Detection
$ flux run security-scanner --input value=0.9 --input threshold=0.7
verdict=violation
severity=critical
```

### Python Integration

```python
import subprocess, json

def scan_value(value: float, threshold: float = 0.7) -> dict:
    result = subprocess.run(
        ["flux", "run", "security-scanner",
         "--input", f"value={value}",
         "--input", f"threshold={threshold}"],
        capture_output=True, text=True,
    )
    # Parse "key=value" output
    return dict(line.split("=") for line in result.stdout.strip().split("\n"))

verdict = scan_value(0.85)
if verdict["verdict"] == "violation":
    print(f"⚠ Blocked: severity {verdict['severity']}")
```

## Example 5: Managing Installed Policies

```bash
# List what's installed locally
$ flux list
deadband-controller   v0.1.0   Thermostat with hysteresis
budget-tracker        v0.1.0   Conservation budget enforcement

# Get detailed metadata
$ flux info deadband-controller
Name: deadband-controller
Version: 0.1.0
Description: Thermostat deadband controller
Inputs: temperature (float, °F)
Outputs: action (idle/cool/heat)
Bytecode: 32 bytes
Conservation: max_steps=100, memory_budget=256

# Update the registry index
$ flux update-index
✓ Registry index updated (4 policies)

# Remove a policy
$ flux remove budget-tracker
✓ Removed budget-tracker
```
