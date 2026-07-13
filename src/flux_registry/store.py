"""
Local policy store — manages installed FLUX policies in ~/.flux/policies/.

Handles:
  - Installing policies from the remote registry (raw.githubusercontent.com)
  - Listing installed policies
  - Retrieving policy metadata and bytecode
  - Removing policies
  - Searching the registry
  - Publishing new policies
"""

import base64
import hashlib
import json
import os
import struct
import time
import urllib.request
from pathlib import Path
from typing import Optional

# Default registry location (static JSON on GitHub)
REGISTRY_BASE = "https://raw.githubusercontent.com/SuperInstance/flux-registry/main"
INDEX_URL = f"{REGISTRY_BASE}/registry/index.json"
POLICY_URL_TEMPLATE = f"{REGISTRY_BASE}/registry/{{name}}.json"

# Local storage
FLUX_HOME = Path.home() / ".flux"
POLICY_DIR = FLUX_HOME / "policies"
INDEX_CACHE = FLUX_HOME / "registry_cache.json"

# FLX0 magic header
FLX0_MAGIC = b'FLX0'

# Known opcodes for validation
KNOWN_OPCODES = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13,
    0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
    0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
    0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    0x30, 0x31,
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
}

# Opcodes that take immediate operands
IMMEDIATE_OPCODES = {0x01, 0x08, 0x1C, 0x1D, 0x22, 0x2D, 0x2E, 0x2F, 0x30,
                     0x40, 0x41, 0x42, 0x43, 0x44, 0x45}


class BytecodeValidationError(Exception):
    """Raised when bytecode fails validation."""


def validate_bytecode(data: bytes) -> dict:
    """Validate FLX0 bytecode and return metadata.

    Returns dict with keys: valid, body_size, instruction_count, has_header.
    Raises BytecodeValidationError if invalid.
    """
    if not data:
        raise BytecodeValidationError("Empty bytecode")

    has_header = data[:4] == FLX0_MAGIC

    if has_header:
        if len(data) < 6:
            raise BytecodeValidationError("Truncated FLX0 header")
        body_size = struct.unpack_from('<H', data, 4)[0]
        body = data[6:]
        if len(body) < body_size:
            raise BytecodeValidationError(
                f"Body size mismatch: header says {body_size}, actual {len(body)}"
            )
    else:
        body_size = len(data)
        body = data

    # Walk the bytecode validating opcodes
    pc = 0
    instruction_count = 0
    while pc < len(body):
        opcode = body[pc]
        pc += 1
        instruction_count += 1

        if opcode not in KNOWN_OPCODES:
            raise BytecodeValidationError(
                f"Unknown opcode 0x{opcode:02X} at offset {pc - 1}"
            )

        # Consume immediate operands
        if opcode in IMMEDIATE_OPCODES:
            if opcode == 0x01:  # PUSH: size-prefixed
                if pc >= len(body):
                    raise BytecodeValidationError("Truncated PUSH operand")
                size = body[pc]
                pc += 1
                if size not in (1, 2, 4):
                    raise BytecodeValidationError(f"Invalid PUSH size: {size}")
                pc += size
            elif opcode == 0x42:  # PUSH_F32
                pc += 4
            elif opcode == 0x43:  # PUSH_I8
                pc += 1
            elif opcode == 0x44:  # PUSH_I16
                pc += 2
            elif opcode == 0x45:  # PUSH_I32
                pc += 4
            else:
                pc += 1  # single-byte operand

            if pc > len(body) + 1:
                raise BytecodeValidationError("Truncated immediate operand")

    return {
        "valid": True,
        "has_header": has_header,
        "body_size": body_size,
        "instruction_count": instruction_count,
    }


def compute_hash(data: bytes) -> str:
    """Compute SHA-256 hash of bytecode."""
    return hashlib.sha256(data).hexdigest()


class PolicyStore:
    """Local store for FLUX policies."""

    def __init__(self, policy_dir: Optional[Path] = None):
        self.policy_dir = policy_dir or POLICY_DIR
        self.policy_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Remote operations
    # ------------------------------------------------------------------

    def fetch_index(self, use_cache: bool = True) -> dict:
        """Fetch the registry index, optionally using a local cache."""
        if use_cache and INDEX_CACHE.exists():
            age = time.time() - INDEX_CACHE.stat().st_mtime
            if age < 300:  # 5-minute cache
                with open(INDEX_CACHE) as f:
                    return json.load(f)

        index = self._fetch_json(INDEX_URL)
        FLUX_HOME.mkdir(parents=True, exist_ok=True)
        with open(INDEX_CACHE, "w") as f:
            json.dump(index, f, indent=2)
        return index

    def install(self, name: str) -> dict:
        """Install a policy from the remote registry."""
        index = self.fetch_index(use_cache=False)
        available = {p["name"]: p for p in index.get("policies", [])}

        if name not in available:
            raise ValueError(
                f"Policy '{name}' not found in registry. "
                f"Available: {', '.join(sorted(available))}"
            )

        # Download full policy JSON
        url = POLICY_URL_TEMPLATE.format(name=name)
        policy = self._fetch_json(url)

        # Write to local store
        dest = self.policy_dir / f"{name}.json"
        with open(dest, "w") as f:
            json.dump(policy, f, indent=2)

        return policy

    def search(self, query: str) -> list[dict]:
        """Search the registry index by name, tag, or description."""
        index = self.fetch_index()
        query_lower = query.lower()
        results = []
        for p in index.get("policies", []):
            score = 0
            name = p.get("name", "").lower()
            desc = p.get("description", "").lower()
            tags = [t.lower() for t in p.get("tags", [])]

            if name == query_lower:
                score += 100
            elif query_lower in name:
                score += 50

            if query_lower in desc:
                score += 20

            for tag in tags:
                if tag == query_lower:
                    score += 40
                elif query_lower in tag:
                    score += 15

            if score > 0:
                results.append({**p, "_score": score})

        results.sort(key=lambda x: x["_score"], reverse=True)
        # Strip score from output
        for r in results:
            del r["_score"]
        return results

    # ------------------------------------------------------------------
    # Publish support
    # ------------------------------------------------------------------

    def publish(self, policy: dict, registry_dir: Optional[Path] = None) -> Path:
        """Write a policy manifest + update the local registry index.

        Args:
            policy: Full policy dict with bytecode, manifest fields.
            registry_dir: Directory containing registry/ with index.json.
                         If None, uses the repo root (auto-detected).

        Returns path to the written policy JSON.
        """
        if registry_dir is None:
            registry_dir = self._find_registry_dir()

        registry_path = registry_dir / "registry"
        registry_path.mkdir(parents=True, exist_ok=True)
        index_path = registry_path / "index.json"

        # Write policy file
        policy_path = registry_path / f"{policy['name']}.json"
        with open(policy_path, "w") as f:
            json.dump(policy, f, indent=2)

        # Update index
        if index_path.exists():
            with open(index_path) as f:
                index = json.load(f)
        else:
            index = {
                "registry": "flux-registry",
                "version": "0.1.0",
                "updated": time.strftime("%Y-%m-%d"),
                "policies": [],
                "total_policies": 0,
            }

        # Remove existing entry for this policy if present
        index["policies"] = [
            p for p in index.get("policies", []) if p.get("name") != policy["name"]
        ]

        # Add new entry
        entry = {
            "name": policy["name"],
            "version": policy["version"],
            "description": policy.get("description", ""),
            "author": policy.get("author", "unknown"),
            "tags": policy.get("tags", []),
            "bytecode_size": policy.get("bytecode_size", 0),
            "bytecode_hash": policy.get("bytecode_hash", "")[:32] + "...",
            "url": (
                f"https://raw.githubusercontent.com/SuperInstance/flux-registry/"
                f"main/registry/{policy['name']}.json"
            ),
        }
        index["policies"].append(entry)
        index["total_policies"] = len(index["policies"])
        index["updated"] = time.strftime("%Y-%m-%d")

        with open(index_path, "w") as f:
            json.dump(index, f, indent=2)

        return policy_path

    @staticmethod
    def _find_registry_dir() -> Path:
        """Try to locate the flux-registry repo root."""
        candidates = [
            Path.cwd(),
            Path.home() / ".flux" / "flux-registry",
            Path("/tmp/flux-registry-build"),
        ]
        for c in candidates:
            if (c / "registry" / "index.json").exists() or (c / "pyproject.toml").exists():
                return c
        return Path.cwd()

    # ------------------------------------------------------------------
    # Local operations
    # ------------------------------------------------------------------

    def list_installed(self) -> list[dict]:
        """List all installed policies (metadata only)."""
        policies = []
        for f in sorted(self.policy_dir.glob("*.json")):
            try:
                with open(f) as fh:
                    p = json.load(fh)
                policies.append({
                    "name": p["name"],
                    "version": p["version"],
                    "description": p.get("description", ""),
                    "bytecode_size": p.get("bytecode_size", "?"),
                })
            except (json.JSONDecodeError, KeyError):
                continue
        return policies

    def list_remote(self) -> list[dict]:
        """List all policies available in the remote registry."""
        index = self.fetch_index()
        return index.get("policies", [])

    def get(self, name: str) -> dict:
        """Get a locally installed policy by name."""
        path = self.policy_dir / f"{name}.json"
        if not path.exists():
            raise FileNotFoundError(
                f"Policy '{name}' is not installed. Run: flux install {name}"
            )
        with open(path) as f:
            return json.load(f)

    def get_bytecode(self, name: str) -> bytes:
        """Get the decoded bytecode for an installed policy."""
        policy = self.get(name)
        return base64.b64decode(policy["bytecode"])

    def remove(self, name: str) -> bool:
        """Remove an installed policy."""
        path = self.policy_dir / f"{name}.json"
        if path.exists():
            path.unlink()
            return True
        return False

    def is_installed(self, name: str) -> bool:
        """Check if a policy is installed locally."""
        return (self.policy_dir / f"{name}.json").exists()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _fetch_json(url: str) -> dict:
        """Fetch JSON from a URL with a user-agent."""
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "flux-registry/0.2.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
