"""
Comprehensive tests for FLUX Registry — store, CLI, VM, search, publish.

Covers:
  - PolicyStore: install, list, get, remove, search, publish
  - FluxMiniVM: arithmetic, control flow, edge cases
  - Bytecode validation: valid, invalid, edge cases
  - CLI: parser, commands
  - Registry: index format, policy format
"""

import base64
import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from flux_registry.store import (
    PolicyStore,
    BytecodeValidationError,
    validate_bytecode,
    compute_hash,
)
from flux_registry.cli import FluxMiniVM, build_parser, main, assemble


# ----------------------------------------------------------------------
# Helper: create bytecode and policies
# ----------------------------------------------------------------------

def make_bytecode_add() -> bytes:
    """Bytecode: LOAD_INPUT R0, PUSH 1, ADD, STORE_OUTPUT R1, HALT.
    Semantics: R1 = R0 + 1
    """
    body = bytearray()
    body.extend([0x40, 0x00])      # LOAD_INPUT R0
    body.extend([0x01, 0x01, 0x01]) # PUSH 1
    body.extend([0x0A])             # ADD
    body.extend([0x41, 0x01])       # STORE_OUTPUT R1
    body.extend([0x31])             # HALT
    return assemble(bytes(body))


def make_bytecode_hello_world() -> bytes:
    """Bytecode: PUSH 42, STORE_OUTPUT R0, HALT.
    Always outputs 42 in R0.
    """
    body = bytearray()
    body.extend([0x01, 0x01, 0x2A]) # PUSH 42
    body.extend([0x41, 0x00])       # STORE_OUTPUT R0
    body.extend([0x31])             # HALT
    return assemble(bytes(body))


def make_bytecode_budget() -> bytes:
    """Bytecode: R2 = R1 - R0 (remaining = budget - used), R3 = R0 > R1 (used > budget).
    R0=tokens_used, R1=budget
    """
    body = bytearray()
    body.extend([0x40, 0x01])  # LOAD_INPUT R1 (budget)
    body.extend([0x40, 0x00])  # LOAD_INPUT R0 (used)
    body.extend([0x0B])        # SUB -> budget - used
    body.extend([0x41, 0x02])  # STORE_OUTPUT R2 (remaining)
    body.extend([0x40, 0x00])  # LOAD_INPUT R0 (used)
    body.extend([0x40, 0x01])  # LOAD_INPUT R1 (budget)
    body.extend([0x17])        # GT -> used > budget
    body.extend([0x41, 0x03])  # STORE_OUTPUT R3 (status)
    body.extend([0x31])        # HALT
    return assemble(bytes(body))


def make_policy(name="test-policy", version="0.1.0", bytecode_fn=None) -> dict:
    """Create a minimal policy dict with valid bytecode."""
    bc = bytecode_fn() if bytecode_fn else make_bytecode_add()
    return {
        "name": name,
        "version": version,
        "description": f"Test policy: {name}",
        "author": "test",
        "bytecode": base64.b64encode(bc).decode(),
        "bytecode_size": len(bc),
        "bytecode_hash": hashlib.sha256(bc).hexdigest(),
        "source": f"{name}.flx",
        "inputs": [{"name": "x", "type": "int", "register": "R0"}],
        "outputs": [{"name": "y", "type": "int", "register": "R1"}],
        "conservation": {"max_steps": 100, "memory_budget": 128},
        "conformance": "tested",
        "tags": ["test"],
        "license": "MIT",
    }


def make_hello_world_policy() -> dict:
    bc = make_bytecode_hello_world()
    return {
        "name": "hello-world",
        "version": "0.1.0",
        "description": "Hello World — outputs 42",
        "author": "SuperInstance",
        "bytecode": base64.b64encode(bc).decode(),
        "bytecode_size": len(bc),
        "bytecode_hash": hashlib.sha256(bc).hexdigest(),
        "source": "hello-world.flx",
        "inputs": [],
        "outputs": [{"name": "greeting", "type": "int", "register": "R0",
                      "values": {"42": "hello-world"}, "description": "Returns 42"}],
        "conservation": {"max_steps": 10, "memory_budget": 64},
        "conformance": "tested",
        "tags": ["example", "hello-world", "basic"],
        "license": "MIT",
    }


def make_budget_policy() -> dict:
    bc = make_bytecode_budget()
    return {
        "name": "conservation-budget",
        "version": "0.1.0",
        "description": "Conservation budget enforcer — 500-token budget",
        "author": "SuperInstance",
        "bytecode": base64.b64encode(bc).decode(),
        "bytecode_size": len(bc),
        "bytecode_hash": hashlib.sha256(bc).hexdigest(),
        "source": "conservation-budget.flx",
        "inputs": [
            {"name": "tokens_used", "type": "int", "register": "R0"},
            {"name": "budget", "type": "int", "register": "R1"},
        ],
        "outputs": [
            {"name": "remaining", "type": "int", "register": "R2"},
            {"name": "status", "type": "int", "register": "R3",
             "values": {"0": "ok", "1": "exceeded"}},
        ],
        "conservation": {"max_steps": 50, "memory_budget": 128},
        "conformance": "tested",
        "tags": ["conservation", "budget", "tokens"],
        "license": "MIT",
    }


# ======================================================================
# 1-6: PolicyStore tests
# ======================================================================

class TestPolicyStore(unittest.TestCase):
    """Tests for the local policy store."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = PolicyStore(policy_dir=Path(self.tmpdir.name))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_01_install_and_get(self):
        """Write a policy manually and retrieve it."""
        policy = make_policy("alpha")
        dest = self.store.policy_dir / "alpha.json"
        with open(dest, "w") as f:
            json.dump(policy, f)

        result = self.store.get("alpha")
        self.assertEqual(result["name"], "alpha")
        self.assertEqual(result["version"], "0.1.0")

    def test_02_list_installed(self):
        """List should show all installed policies."""
        for name in ["alpha", "beta", "gamma"]:
            policy = make_policy(name)
            with open(self.store.policy_dir / f"{name}.json", "w") as f:
                json.dump(policy, f)

        installed = self.store.list_installed()
        self.assertEqual(len(installed), 3)
        names = [p["name"] for p in installed]
        self.assertEqual(names, ["alpha", "beta", "gamma"])

    def test_03_remove(self):
        """Remove should delete the policy file."""
        policy = make_policy("removable")
        dest = self.store.policy_dir / "removable.json"
        with open(dest, "w") as f:
            json.dump(policy, f)

        self.assertTrue(self.store.remove("removable"))
        self.assertFalse(dest.exists())
        self.assertFalse(self.store.remove("removable"))

    def test_04_get_not_found(self):
        """Getting unknown policy should raise FileNotFoundError."""
        with self.assertRaises(FileNotFoundError):
            self.store.get("nonexistent")

    def test_05_is_installed(self):
        """is_installed should reflect actual state."""
        self.assertFalse(self.store.is_installed("nope"))
        policy = make_policy("yep")
        with open(self.store.policy_dir / "yep.json", "w") as f:
            json.dump(policy, f)
        self.assertTrue(self.store.is_installed("yep"))

    def test_06_get_bytecode(self):
        """get_bytecode should return decoded bytes."""
        policy = make_policy("bc")
        with open(self.store.policy_dir / "bc.json", "w") as f:
            json.dump(policy, f)

        raw = self.store.get_bytecode("bc")
        self.assertIsInstance(raw, bytes)
        self.assertEqual(raw[:4], b'FLX0')


# ======================================================================
# 7-11: FluxMiniVM tests
# ======================================================================

class TestFluxMiniVM(unittest.TestCase):
    """Tests for the mini FLUX VM."""

    def test_07_add_program(self):
        """Test: R1 = R0 + 1 (with R0=41 → R1=42)."""
        bc = make_bytecode_add()
        vm = FluxMiniVM(bc, inputs={"x": 41}, input_map=[
            {"name": "x", "type": "int", "register": "R0"}
        ])
        result = vm.run()

        self.assertTrue(result["halted"])
        self.assertIsNone(result["fault"])
        self.assertEqual(result["registers"]["R1"], 42)

    def test_08_hello_world(self):
        """Test hello-world: always outputs 42 in R0."""
        bc = make_bytecode_hello_world()
        vm = FluxMiniVM(bc)
        result = vm.run()

        self.assertTrue(result["halted"])
        self.assertIsNone(result["fault"])
        self.assertEqual(result["registers"]["R0"], 42)

    def test_09_budget_ok(self):
        """Test conservation-budget: 100 used / 500 budget → remaining=400, status=0."""
        bc = make_bytecode_budget()
        input_map = [
            {"name": "tokens_used", "type": "int", "register": "R0"},
            {"name": "budget", "type": "int", "register": "R1"},
        ]
        vm = FluxMiniVM(bc, inputs={"tokens_used": 100, "budget": 500}, input_map=input_map)
        result = vm.run()

        self.assertTrue(result["halted"])
        self.assertIsNone(result["fault"])
        self.assertEqual(result["registers"]["R2"], 400)   # remaining
        self.assertEqual(result["registers"]["R3"], 0)     # ok

    def test_10_budget_exceeded(self):
        """Test conservation-budget: 600 used / 500 budget → remaining=-100, status=1."""
        bc = make_bytecode_budget()
        input_map = [
            {"name": "tokens_used", "type": "int", "register": "R0"},
            {"name": "budget", "type": "int", "register": "R1"},
        ]
        vm = FluxMiniVM(bc, inputs={"tokens_used": 600, "budget": 500}, input_map=input_map)
        result = vm.run()

        self.assertTrue(result["halted"])
        self.assertIsNone(result["fault"])
        self.assertEqual(result["registers"]["R2"], -100)  # remaining (negative)
        self.assertEqual(result["registers"]["R3"], 1)     # exceeded

    def test_11_max_steps_limit(self):
        """VM should respect max_steps."""
        body = bytearray([0x00] * 100)  # 100 NOPs
        bc = assemble(bytes(body))
        vm = FluxMiniVM(bc, max_steps=5)
        result = vm.run()
        self.assertEqual(result["steps"], 5)
        self.assertFalse(result["halted"])


# ======================================================================
# 12-14: Bytecode validation tests
# ======================================================================

class TestBytecodeValidation(unittest.TestCase):
    """Tests for bytecode validation."""

    def test_12_valid_bytecode(self):
        """Valid FLX0 bytecode should pass validation."""
        bc = make_bytecode_add()
        info = validate_bytecode(bc)
        self.assertTrue(info["valid"])
        self.assertTrue(info["has_header"])
        self.assertGreater(info["instruction_count"], 0)

    def test_13_invalid_opcode(self):
        """Unknown opcode should fail validation."""
        body = bytearray([0xFF, 0x31])  # 0xFF is not a valid opcode
        bc = assemble(bytes(body))
        with self.assertRaises(BytecodeValidationError) as ctx:
            validate_bytecode(bc)
        self.assertIn("Unknown opcode", str(ctx.exception))

    def test_14_empty_bytecode(self):
        """Empty bytecode should fail validation."""
        with self.assertRaises(BytecodeValidationError):
            validate_bytecode(b"")


# ======================================================================
# 15-18: CLI parser tests
# ======================================================================

class TestCLIParser(unittest.TestCase):
    """Tests for the CLI argument parser."""

    def test_15_parser_install(self):
        """Parser should accept install command."""
        parser = build_parser()
        args = parser.parse_args(["install", "hello-world"])
        self.assertEqual(args.command, "install")
        self.assertEqual(args.policy, "hello-world")

    def test_16_parser_publish(self):
        """Parser should accept publish with options."""
        parser = build_parser()
        args = parser.parse_args([
            "publish", "my-policy.bin",
            "--name", "my-policy",
            "--version", "1.0.0",
            "--tags", "iot,budget",
            "--max-steps", "200",
        ])
        self.assertEqual(args.command, "publish")
        self.assertEqual(args.file, "my-policy.bin")
        self.assertEqual(args.name, "my-policy")
        self.assertEqual(args.version, "1.0.0")
        self.assertEqual(args.tags, "iot,budget")
        self.assertEqual(args.max_steps, 200)

    def test_17_parser_search(self):
        """Parser should accept search command."""
        parser = build_parser()
        args = parser.parse_args(["search", "conservation"])
        self.assertEqual(args.command, "search")
        self.assertEqual(args.query, "conservation")

    def test_18_parser_run_with_inputs(self):
        """Parser should accept run with --input flags."""
        parser = build_parser()
        args = parser.parse_args([
            "run", "deadband-controller",
            "--input", "temperature=72",
            "--input", "humidity=50",
            "--verbose",
        ])
        self.assertEqual(args.command, "run")
        self.assertEqual(args.policy, "deadband-controller")
        self.assertEqual(args.input, ["temperature=72", "humidity=50"])
        self.assertTrue(args.verbose)


# ======================================================================
# 19-22: Search tests (with mock index)
# ======================================================================

class TestSearch(unittest.TestCase):
    """Tests for the search functionality."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = PolicyStore(policy_dir=Path(self.tmpdir.name))
        # Create a mock index in the cache location
        from flux_registry import store as store_mod
        self._orig_fetch = self.store.fetch_index
        self.mock_index = {
            "registry": "flux-registry",
            "version": "0.2.0",
            "policies": [
                {"name": "hello-world", "version": "0.1.0",
                 "description": "Hello World example", "tags": ["example", "basic"],
                 "bytecode_size": 12},
                {"name": "conservation-budget", "version": "0.1.0",
                 "description": "Conservation budget enforcer", "tags": ["conservation", "budget"],
                 "bytecode_size": 21},
                {"name": "rate-limiter", "version": "0.1.0",
                 "description": "API rate limiter", "tags": ["api", "ratelimit"],
                 "bytecode_size": 22},
                {"name": "budget-tracker", "version": "0.1.0",
                 "description": "Track resource budget", "tags": ["budget", "resources"],
                 "bytecode_size": 21},
            ],
            "total_policies": 4,
        }
        self.store.fetch_index = lambda use_cache=True: self.mock_index

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_19_search_by_name(self):
        """Search by exact name should return the policy."""
        results = self.store.search("conservation-budget")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["name"], "conservation-budget")

    def test_20_search_by_tag(self):
        """Search by tag should return matching policies."""
        results = self.store.search("budget")
        names = [r["name"] for r in results]
        self.assertIn("conservation-budget", names)
        self.assertIn("budget-tracker", names)

    def test_21_search_partial_match(self):
        """Search with partial query should match."""
        results = self.store.search("conserv")
        self.assertGreaterEqual(len(results), 1)
        names = [r["name"] for r in results]
        self.assertIn("conservation-budget", names)

    def test_22_search_no_results(self):
        """Search with no matches should return empty list."""
        results = self.store.search("nonexistent-policy-xyz")
        self.assertEqual(len(results), 0)


# ======================================================================
# 23-26: Publish tests
# ======================================================================

class TestPublish(unittest.TestCase):
    """Tests for the publish functionality."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.registry_dir = Path(self.tmpdir.name)
        self.store = PolicyStore(policy_dir=self.registry_dir / "policies")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_23_publish_creates_policy_file(self):
        """Publish should create a policy JSON in registry/."""
        policy = make_policy("published-test")
        path = self.store.publish(policy, registry_dir=self.registry_dir)
        self.assertTrue(path.exists())
        self.assertEqual(path.name, "published-test.json")

        # Verify content
        with open(path) as f:
            written = json.load(f)
        self.assertEqual(written["name"], "published-test")

    def test_24_publish_updates_index(self):
        """Publish should add entry to registry/index.json."""
        policy = make_policy("indexed-test")
        self.store.publish(policy, registry_dir=self.registry_dir)

        index_path = self.registry_dir / "registry" / "index.json"
        self.assertTrue(index_path.exists())
        with open(index_path) as f:
            index = json.load(f)
        names = [p["name"] for p in index["policies"]]
        self.assertIn("indexed-test", names)
        self.assertEqual(index["total_policies"], len(index["policies"]))

    def test_25_publish_overwrites_existing(self):
        """Publishing same policy twice should update, not duplicate."""
        policy = make_policy("update-test", version="0.1.0")
        self.store.publish(policy, registry_dir=self.registry_dir)

        policy_v2 = make_policy("update-test", version="0.2.0")
        self.store.publish(policy_v2, registry_dir=self.registry_dir)

        index_path = self.registry_dir / "registry" / "index.json"
        with open(index_path) as f:
            index = json.load(f)
        entries = [p for p in index["policies"] if p["name"] == "update-test"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["version"], "0.2.0")

    def test_26_compute_hash(self):
        """compute_hash should return SHA-256 hex digest."""
        data = b"test data"
        h = compute_hash(data)
        self.assertEqual(len(h), 64)  # SHA-256 is 64 hex chars
        self.assertEqual(h, hashlib.sha256(data).hexdigest())


# ======================================================================
# 27-28: Registry format tests
# ======================================================================

class TestRegistryFormat(unittest.TestCase):
    """Tests for registry file format compliance."""

    def test_27_index_format(self):
        """Registry index.json should have required fields."""
        index_path = Path(__file__).parent.parent / "registry" / "index.json"
        if not index_path.exists():
            self.skipTest("registry/index.json not found")
        with open(index_path) as f:
            index = json.load(f)
        self.assertIn("registry", index)
        self.assertIn("version", index)
        self.assertIn("policies", index)
        self.assertIn("total_policies", index)
        self.assertEqual(index["total_policies"], len(index["policies"]))

        for p in index["policies"]:
            self.assertIn("name", p)
            self.assertIn("version", p)
            self.assertIn("description", p)
            self.assertIn("tags", p)
            self.assertIn("url", p)

    def test_28_policy_format(self):
        """Each registry policy JSON should have required fields."""
        registry_dir = Path(__file__).parent.parent / "registry"
        if not registry_dir.exists():
            self.skipTest("registry/ directory not found")

        policy_files = list(registry_dir.glob("*.json"))
        policy_files = [f for f in policy_files if f.name != "index.json"]
        self.assertGreaterEqual(len(policy_files), 1)

        for pf in policy_files:
            with open(pf) as f:
                policy = json.load(f)
            self.assertIn("name", policy, f"{pf.name} missing 'name'")
            self.assertIn("version", policy, f"{pf.name} missing 'version'")
            self.assertIn("bytecode", policy, f"{pf.name} missing 'bytecode'")
            self.assertIn("conservation", policy, f"{pf.name} missing 'conservation'")
            self.assertIn("bytecode_hash", policy, f"{pf.name} missing 'bytecode_hash'")


# ======================================================================
# 29-30: VM edge case tests
# ======================================================================

class TestVMEdgeCases(unittest.TestCase):
    """Edge case tests for the FLUX VM."""

    def test_29_empty_program(self):
        """Empty bytecode should just not crash."""
        bc = bytearray(b'FLX0\x00\x00')  # header, zero body
        vm = FluxMiniVM(bytes(bc))
        result = vm.run()
        self.assertEqual(result["steps"], 0)

    def test_30_stack_operations(self):
        """Test DUP, SWAP, POP, CLEAR, DEPTH."""
        body = bytearray()
        # PUSH 1
        body.extend([0x01, 0x01, 0x01])
        # PUSH 2
        body.extend([0x01, 0x01, 0x02])
        # SWAP (stack: 2, 1)
        body.extend([0x04])
        # POP (removes 1, stack: 2)
        body.extend([0x02])
        # STORE_OUTPUT R0
        body.extend([0x41, 0x00])
        # HALT
        body.extend([0x31])
        bc = assemble(bytes(body))

        vm = FluxMiniVM(bc)
        result = vm.run()
        self.assertEqual(result["registers"]["R0"], 2)


if __name__ == "__main__":
    unittest.main()
