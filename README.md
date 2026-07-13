# FLUX Registry

> **npm for agent policies.** Pre-compiled FLUX bytecode, installable and runnable.

Pre-compiled agent policies, installable and runnable. The registry is a static
JSON index on GitHub — no server required. The CLI downloads from
`raw.githubusercontent.com` and caches policies locally in `~/.flux/policies/`.

## Install

```bash
pip install flux-registry
```

## Quick Start

```bash
# Browse available policies
flux list --remote

# Search for policies
flux search conservation

# Install a policy
flux install hello-world

# Run it
flux run hello-world
# Output: greeting=42 (hello-world)

# Install and run conservation-budget
flux install conservation-budget
flux run conservation-budget --input tokens_used=100 --input budget=500
# Output: remaining=400, status=ok

flux run conservation-budget --input tokens_used=600 --input budget=500
# Output: remaining=-100, status=exceeded

# Get details
flux info conservation-budget
```

## Commands

| Command | Description |
|---------|-------------|
| `flux install <policy>` | Install a policy from the remote registry |
| `flux publish <file.bin>` | Validate bytecode and publish a policy to the registry |
| `flux search <query>` | Search the registry by name, tag, or description |
| `flux list [--remote]` | List installed (or remote) policies |
| `flux info <policy>` | Show detailed metadata, inputs, outputs |
| `flux run <policy> --input K=V` | Execute a policy with given inputs |
| `flux remove <policy>` | Remove an installed policy |
| `flux update-index` | Refresh the local registry cache |

### `flux install <policy>`

Downloads a policy from the remote registry and saves it to `~/.flux/policies/`.

```bash
flux install deadband-controller
# ⬇ Installing 'deadband-controller' from FLUX registry...
# ✅ Installed deadband-controller v0.1.0
```

### `flux publish <file.bin>`

Validates FLX0 bytecode, creates a manifest (name, version, conservation laws,
hash), and publishes to the registry index.

```bash
flux publish my-policy.bin \
  --name "my-cool-policy" \
  --version "1.0.0" \
  --description "Does something cool" \
  --tags "iot,automation" \
  --max-steps 200 \
  --memory-budget 512 \
  --author "Your Name"
```

**Options:**

| Flag | Description | Default |
|------|-------------|---------|
| `--name` | Policy name | Filename stem |
| `--version` | Semantic version | `0.1.0` |
| `--author` | Author name | Current user |
| `--description` `-d` | Policy description | `FLUX policy: <name>` |
| `--tags` | Comma-separated tags | Policy name |
| `--max-steps` | Max VM steps | `100` |
| `--memory-budget` | Memory budget (bytes) | `256` |
| `--license` | License identifier | `MIT` |
| `--registry-dir` | Path to registry repo root | Auto-detected |

### `flux search <query>`

Searches the registry by policy name, tags, and description. Returns ranked
results.

```bash
flux search conservation
# 🔍 Found 2 policies matching 'conservation':
#
#   NAME                     VERSION    SIZE     DESCRIPTION
#   ──────────────────────── ────────── ──────── ──────────────────────────────
#   conservation-budget      0.1.0      21       Conservation budget enforcer…
#   budget-tracker           0.1.0      21       Conservation budget tracker…
```

### `flux list [--remote]`

- `flux list` — lists policies installed locally in `~/.flux/policies/`
- `flux list --remote` — lists all policies in the remote registry

### `flux info <policy>`

Shows full metadata for a policy: version, author, inputs, outputs,
conservation limits, bytecode hash, and conformance info.

### `flux run <policy> --input K=V`

Runs a policy on the built-in FLUX mini VM. Auto-installs if not present.

```bash
flux run deadband-controller --input temperature=80
# Outputs:
#   action = cool

flux run deadband-controller --input temperature=60 --verbose
# Outputs:
#   action = heat
#
# Steps: 11, Stack depth: 0
```

## Available Policies

| Policy | Description | Inputs | Outputs |
|--------|-------------|--------|---------|
| `hello-world` | Minimal FLUX program — outputs 42 | (none) | greeting: 42 |
| `conservation-budget` | Enforces a 500-token budget with depletion tracking | tokens_used, budget | remaining, status: ok/exceeded |
| `rate-limiter` | Token bucket rate limiting — check and consume tokens | tokens, cost | remaining, allowed: denied/allowed |
| `deadband-controller` | Thermostat with hysteresis — AC at 75°, heat at 65° | temperature (°F) | action: idle/cool/heat |
| `budget-tracker` | Conservation budget tracker — resource limits with depletion | cost, budget | remaining, status: ok/exceeded |
| `security-scanner` | Basic vulnerability detection — threshold-based policy check | value, threshold | verdict: safe/violation, severity |

## Policy Format

Each policy is a JSON file containing:

```json
{
  "name": "hello-world",
  "version": "0.1.0",
  "description": "Hello World — minimal FLUX program",
  "author": "SuperInstance",
  "bytecode": "<base64-encoded FLX0 binary>",
  "source": "hello-world.flx",
  "bytecode_hash": "sha256...",
  "bytecode_size": 12,
  "inputs": [],
  "outputs": [{"name": "greeting", "type": "int", "register": "R0",
               "values": {"42": "hello-world"}}],
  "conservation": {"max_steps": 10, "memory_budget": 64},
  "conservation_laws_enforced": ["max_steps=10", "memory_budget=64"],
  "conformance": "validated on flux-registry 0.2.0",
  "tags": ["example", "hello-world", "basic"],
  "license": "MIT"
}
```

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    FLUX Registry CLI                      │
│                                                           │
│  ┌─────────────────┐    ┌──────────────────┐             │
│  │  flux install   │───▶│  ~/.flux/        │             │
│  │  flux search    │    │  policies/       │             │
│  │  flux publish   │    │  registry_cache  │             │
│  └────────┬────────┘    └────────┬─────────┘             │
│           │                      │                        │
│           │     ┌────────────────▼─────────┐             │
│           │     │   Built-in FLUX Mini VM  │             │
│           │     │   (zero-dependency)      │             │
│           │     └──────────────────────────┘             │
│           │                                               │
│  ┌────────▼────────┐    ┌──────────────────┐             │
│  │  GitHub Raw     │    │  Local Registry  │             │
│  │  index.json     │    │  registry/       │             │
│  │  policy JSONs   │    │  index.json      │             │
│  └─────────────────┘    └──────────────────┘             │
└──────────────────────────────────────────────────────────┘
```

The mini FLUX VM is built into the CLI for zero-dependency local execution.
For production use, policies can be run on any FLUX implementation:

| Runtime | Language | Install |
|---------|----------|---------|
| [flux-vm](https://pypi.org/project/flux-vm/) | Python | `pip install flux-vm` |
| [fluxvm](https://crates.io/crates/fluxvm) | Rust | `cargo add fluxvm` |
| [flux-js](https://www.npmjs.com/package/flux-js) | JavaScript | `npm install flux-js` |

All run the same bytecode — same policy, different shells.

## Conservation Guarantees

Every policy declares conservation limits:

```json
"conservation": {
  "max_steps": 100,
  "memory_budget": 256
}
```

The VM enforces these at runtime — a policy cannot exceed its step count or
memory allocation. This makes FLUX policies safe to run as untrusted code.

## Bytecode Validation

The `flux publish` command validates all bytecode before publishing:

- Checks FLX0 magic header
- Verifies body length matches header
- Walks all opcodes to ensure they're known instructions
- Validates immediate operand encoding
- Computes SHA-256 hash for integrity

Invalid bytecode is rejected with a descriptive error message.

## Publishing Policies

1. Write a policy in `.flx` source
2. Compile with `flux-compiler` to produce a `.bin` file
3. Publish with the CLI:

```bash
flux publish my-policy.bin \
  --name "my-policy" \
  --description "What it does" \
  --tags "tag1,tag2"
```

4. The CLI validates, creates a manifest, and updates the registry index
5. Submit a PR to merge the new policy into the main registry

## Testing

```bash
# Run the full test suite (30 tests)
PYTHONPATH=src python3 -m pytest tests/ -v

# Run specific test class
PYTHONPATH=src python3 -m pytest tests/test_registry.py::TestFluxMiniVM -v
```

## Cross-Implementation

This component exists in two languages:
- **Python** (`pip install flux-registry`) — [SuperInstance/flux-registry](https://github.com/SuperInstance/flux-registry)
- **Rust** (`cargo install flux-registry-cli`) — [SuperInstance/flux-registry-rs](https://github.com/SuperInstance/flux-registry-rs)

Both implement the same specification. Choose based on your runtime.

## License

MIT — Same bytecode, different shells. 🦀

## Ecosystem

### FLUX Runtime
- [flux-vm](https://github.com/SuperInstance/flux-vm) — Python VM (`pip install flux-vm`)
- [flux-core](https://github.com/SuperInstance/flux-core) — Rust VM (`cargo add fluxvm`)
- [flux-js](https://github.com/SuperInstance/flux-js) — JavaScript VM (`npm install flux-js`)
- [flux-compiler](https://github.com/SuperInstance/flux-compiler) — Formal-methods compiler

### Conservation
- [conservation-enforcer](https://github.com/SuperInstance/conservation-enforcer) — Conservation-law enforcement for LLM outputs
- [flux-policy-tester](https://github.com/SuperInstance/flux-policy-tester) — Testing framework for FLUX policies

### Reference
- [PACKAGES.md](https://github.com/SuperInstance/SuperInstance/blob/main/PACKAGES.md) — Full package index
