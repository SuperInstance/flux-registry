"""
Local policy store — manages installed FLUX policies in ~/.flux/policies/.

Handles:
  - Installing policies from the remote registry (raw.githubusercontent.com)
  - Listing installed policies
  - Retrieving policy metadata and bytecode
  - Removing policies
"""

import json
import os
import base64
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
            import time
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
            headers={"User-Agent": "flux-registry/0.1.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
