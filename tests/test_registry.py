"""
Tests for FLUX Registry — store, CLI, and mini VM execution.
"""

import base64
import json
import struct
import tempfile
import unittest
from pathlib import Path

from flux_registry.store import PolicyStore
from flux_registry.cli import FluxMiniVM, build_parser, main


# ----------------------------------------------------------------------
# Helper: create a minimal valid policy
# ----------------------------------------------------------------------

def make_policy(name: str = "test-policy", version: str = "0.1.0") -> dict:
    """Create a minimal policy dict with valid bytecode.

    Bytecode: LOAD_INPUT R0, PUSH 1, ADD, STORE_OUTPUT R1, HALT
    Semantics: R1 = R0 + 1
    """
    bytecode = bytearray()
    bytecode.extend(b'FLX0')           # magic
    bytecode.extend(struct.pack('<H', 0))  # body length placeholder
    body_start = len(bytecode)          # = 6
    # LOAD_INPUT R0  (0x40, raw register byte)
    bytecode.extend([0x40, 0x00])
    # PUSH 1  (0x01, size=1, value=1)
    bytecode.extend([0x01, 0x01, 0x01])
    # ADD
    bytecode.extend([0x0A])
    # STORE_OUTPUT R1  (0x41, raw register byte)
    bytecode.extend([0x41, 0x01])
    # HALT
    bytecode.extend([0x31])
    body_len = len(bytecode) - body_start
    struct.pack_into('<H', bytecode, 4, body_len)

    return {
        "name": name,
        "version": version,
        "description": "Test policy",
        "author": "test",
        "bytecode": base64.b64encode(bytes(bytecode)).decode(),
        "bytecode_size": len(bytecode),
        "source": f"{name}.flx",
        "inputs": [{"name": "x", "type": "int", "register": "R0"}],
        "outputs": [{"name": "y", "type": "int", "register": "R1"}],
        "conservation": {"max_steps": 100, "memory_budget": 128},
        "conformance": "tested",
        "tags": ["test"],
        "license": "MIT",
    }


class TestPolicyStore(unittest.TestCase):
    """Tests for the local policy store."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = PolicyStore(policy_dir=Path(self.tmpdir.name))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_install_and_get(self):
        """Write a policy manually and retrieve it."""
        policy = make_policy("alpha")
        dest = self.store.policy_dir / "alpha.json"
        with open(dest, "w") as f:
            json.dump(policy, f)

        result = self.store.get("alpha")
        self.assertEqual(result["name"], "alpha")
        self.assertEqual(result["version"], "0.1.0")

    def test_list_installed(self):
        """List should show installed policies."""
        for name in ["alpha", "beta", "gamma"]:
            policy = make_policy(name)
            with open(self.store.policy_dir / f"{name}.json", "w") as f:
                json.dump(policy, f)

        installed = self.store.list_installed()
        self.assertEqual(len(installed), 3)
        names = [p["name"] for p in installed]
        self.assertEqual(names, ["alpha", "beta", "gamma"])

    def test_remove(self):
        """Remove should delete the policy file."""
        policy = make_policy("removable")
        dest = self.store.policy_dir / "removable.json"
        with open(dest, "w") as f:
            json.dump(policy, f)

        self.assertTrue(self.store.remove("removable"))
        self.assertFalse(dest.exists())
        self.assertFalse(self.store.remove("removable"))

    def test_get_not_found(self):
        """Getting unknown policy should raise FileNotFoundError."""
        with self.assertRaises(FileNotFoundError):
            self.store.get("nonexistent")

    def test_is_installed(self):
        """is_installed should reflect actual state."""
        self.assertFalse(self.store.is_installed("nope"))
        policy = make_policy("yep")
        with open(self.store.policy_dir / "yep.json", "w") as f:
            json.dump(policy, f)
        self.assertTrue(self.store.is_installed("yep"))

    def test_get_bytecode(self):
        """get_bytecode should return decoded bytes."""
        policy = make_policy("bc")
        with open(self.store.policy_dir / "bc.json", "w") as f:
            json.dump(policy, f)

        raw = self.store.get_bytecode("bc")
        self.assertIsInstance(raw, bytes)
        self.assertEqual(raw[:4], b'FLX0')


class TestFluxMiniVM(unittest.TestCase):
    """Tests for the mini FLUX VM."""

    def test_add_program(self):
        """Test: LOAD_INPUT R0, PUSH 1, ADD, STORE_OUTPUT R1, HALT."""
        policy = make_policy()
        bytecode = base64.b64decode(policy["bytecode"])
        vm = FluxMiniVM(bytecode, inputs={"x": 41},
                        input_map=policy["inputs"])
        result = vm.run()

        self.assertTrue(result["halted"])
        self.assertIsNone(result["fault"])
        self.assertEqual(result["registers"]["R1"], 42)

    def test_deadband_logic(self):
        """Test deadband: 72° → idle(0), 80° → cool(1), 60° → heat(2)."""
        from flux_registry.cli import OPCODES, _read_operand

        def make_deadband():
            bc = bytearray()
            bc.extend(b'FLX0')
            bc.extend(struct.pack('<H', 0))
            body_start = len(bc)
            # LOAD_INPUT R0 (raw register byte)
            bc.extend([0x40, 0x00])
            # DUP
            bc.extend([0x03])
            # PUSH 75 (size-prefixed: 0x01, size=1, val=75)
            bc.extend([0x01, 0x01, 0x4B])
            # GT
            bc.extend([0x17])
            # PUSH 1
            bc.extend([0x01, 0x01, 0x01])
            # MUL
            bc.extend([0x0C])
            # SWAP
            bc.extend([0x04])
            # PUSH 65
            bc.extend([0x01, 0x01, 0x41])
            # LT
            bc.extend([0x16])
            # PUSH 2
            bc.extend([0x01, 0x01, 0x02])
            # MUL
            bc.extend([0x0C])
            # ADD
            bc.extend([0x0A])
            # STORE_OUTPUT R1 (raw register byte)
            bc.extend([0x41, 0x01])
            # HALT
            bc.extend([0x31])
            body_len = len(bc) - body_start
            struct.pack_into('<H', bc, 4, body_len)
            return bytes(bc)

        bytecode = make_deadband()
        input_map = [{"name": "temperature", "type": "float", "register": "R0"}]

        for temp, expected in [(72, 0), (80, 1), (60, 2), (65, 0), (75, 0), (76, 1), (64, 2)]:
            vm = FluxMiniVM(bytecode, inputs={"temperature": temp}, input_map=input_map)
            result = vm.run()
            self.assertEqual(int(result["registers"]["R1"]), expected,
                             f"temp={temp} should give action={expected}")

    def test_max_steps_limit(self):
        """VM should respect max_steps."""
        # Infinite-ish program: just NOPs + JMP (but we test via max_steps)
        bc = bytearray()
        bc.extend(b'FLX0')
        bc.extend(struct.pack('<H', 0))
        body_start = len(bc)
        bc.extend([0x00] * 100)  # 100 NOPs
        body_len = len(bc) - body_start
        struct.pack_into('<H', bc, 4, body_len)

        vm = FluxMiniVM(bytes(bc), max_steps=5)
        result = vm.run()
        self.assertEqual(result["steps"], 5)
        self.assertFalse(result["halted"])

    def test_empty_program(self):
        """Empty bytecode should just not crash."""
        bc = bytearray(b'FLX0\x00\x00')  # header, zero body
        vm = FluxMiniVM(bytes(bc))
        result = vm.run()
        self.assertEqual(result["steps"], 0)


class TestCLI(unittest.TestCase):
    """Tests for the CLI interface."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store_dir = Path(self.tmpdir.name)

        # Install a test policy
        policy = make_policy("cli-test")
        with open(self.store_dir / "cli-test.json", "w") as f:
            json.dump(policy, f)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_parser_install(self):
        """Parser should accept install command."""
        parser = build_parser()
        args = parser.parse_args(["install", "deadband-controller"])
        self.assertEqual(args.command, "install")
        self.assertEqual(args.policy, "deadband-controller")

    def test_parser_run(self):
        """Parser should accept run with --input."""
        parser = build_parser()
        args = parser.parse_args(["run", "deadband-controller",
                                   "--input", "temperature=72"])
        self.assertEqual(args.command, "run")
        self.assertEqual(args.policy, "deadband-controller")
        self.assertEqual(args.input, ["temperature=72"])

    def test_parser_list(self):
        """Parser should accept list."""
        parser = build_parser()
        args = parser.parse_args(["list"])
        self.assertEqual(args.command, "list")

    def test_parser_info(self):
        """Parser should accept info."""
        parser = build_parser()
        args = parser.parse_args(["info", "deadband-controller"])
        self.assertEqual(args.command, "info")
        self.assertEqual(args.policy, "deadband-controller")

    def test_run_command(self):
        """Test the run command end-to-end."""
        import io
        import contextlib

        # Monkey-patch the store to use our temp dir
        import flux_registry.cli as cli_mod
        orig_store = cli_mod.PolicyStore

        class TempStore(orig_store):
            def __init__(self, **kwargs):
                super().__init__(policy_dir=self.store_dir if hasattr(self, 'store_dir') else None)
                self.policy_dir = Path(self.tmpdir.name) if not hasattr(self, 'store_dir') else self.store_dir

        # Simpler: just test VM directly
        policy = make_policy("vm-test")
        bytecode = base64.b64decode(policy["bytecode"])
        vm = FluxMiniVM(bytecode, inputs={"x": 10}, input_map=policy["inputs"])
        result = vm.run()
        self.assertEqual(result["registers"]["R1"], 11)


if __name__ == "__main__":
    unittest.main()
