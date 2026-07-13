"""
FLUX Registry CLI — install, publish, search, list, run agent policies.

Commands:
    flux install <policy>          Install a policy from the remote registry
    flux publish <file.bin>        Validate and publish a policy to the registry
    flux search <query>            Search the registry by name/tag/description
    flux list [--remote]           List installed (or remote) policies
    flux info <policy>             Show detailed info about a policy
    flux run <policy> --input K=V  Run a policy with given inputs
    flux remove <policy>           Remove an installed policy
    flux update-index              Refresh the local registry cache
"""

import argparse
import base64
import getpass
import json
import struct
import sys
import time
from pathlib import Path
from typing import Any

from .store import (
    PolicyStore,
    BytecodeValidationError,
    validate_bytecode,
    compute_hash,
)

# ----------------------------------------------------------------------
# Mini FLUX VM for local policy execution
# ----------------------------------------------------------------------

# Opcode constants (matching the flux-vm ISA)
OPCODES = {
    0x00: ("NOP", 0), 0x01: ("PUSH", -1), 0x02: ("POP", 0), 0x03: ("DUP", 0),
    0x04: ("SWAP", 0), 0x05: ("OVER", 0), 0x06: ("ROT", 0), 0x07: ("CLEAR", 0),
    0x08: ("PEEK", -1), 0x09: ("DEPTH", 0),
    0x0A: ("ADD", 0), 0x0B: ("SUB", 0), 0x0C: ("MUL", 0), 0x0D: ("DIV", 0),
    0x0E: ("MOD", 0), 0x0F: ("EXP", 0), 0x10: ("NEG", 0), 0x11: ("INC", 0),
    0x12: ("DEC", 0), 0x13: ("ABS", 0),
    0x14: ("EQ", 0), 0x15: ("NEQ", 0), 0x16: ("LT", 0), 0x17: ("GT", 0),
    0x18: ("LTE", 0), 0x19: ("GTE", 0), 0x1A: ("ISZERO", 0), 0x1B: ("WITHIN", 0),
    0x1C: ("SET_RANGE_MIN", -1), 0x1D: ("SET_RANGE_MAX", -1), 0x1E: ("CHECK_RANGE", 0),
    0x1F: ("CLEAR_RANGE", 0), 0x20: ("GET_RANGE_MIN", 0), 0x21: ("GET_RANGE_MAX", 0),
    0x22: ("SET_DOMAIN", -1), 0x23: ("CHECK_DOMAIN", 0), 0x24: ("IS_IN_DOMAIN", 0),
    0x25: ("CLEAR_DOMAIN", 0),
    0x26: ("AND", 0), 0x27: ("OR", 0), 0x28: ("XOR", 0), 0x29: ("NOT", 0),
    0x2A: ("TIMESTAMP_PUSH", 0), 0x2B: ("TIME_COMPARE", 0), 0x2C: ("TIME_WINDOW_VALID", 0),
    0x2D: ("VERIFY_HASH", -1), 0x2E: ("CHECK_SIGNATURE", -1), 0x2F: ("RESTRICT_EXEC", -1),
    0x30: ("JMP", -1), 0x31: ("HALT", 0),
    0x40: ("LOAD_INPUT", -1), 0x41: ("STORE_OUTPUT", -1),
    0x42: ("PUSH_F32", -1), 0x43: ("PUSH_I8", -1), 0x44: ("PUSH_I16", -1),
    0x45: ("PUSH_I32", -1), 0x46: ("ASSERT", 0),
}

# Opcodes that take a single immediate operand encoded after them
IMMEDIATE_OPS = {0x01, 0x08, 0x1C, 0x1D, 0x22, 0x2D, 0x2E, 0x2F, 0x30,
                 0x40, 0x41, 0x42, 0x43, 0x44, 0x45}


def _read_operand(bytecode: bytes, pc: int) -> tuple[int | float, int]:
    """Read an immediate operand after an opcode. Returns (value, new_pc).

    The opcode byte is at bytecode[pc-1]; operand data starts at bytecode[pc].
    """
    opcode = bytecode[pc - 1]

    if pc >= len(bytecode):
        return 0, pc

    # PUSH (0x01): size-prefixed integer literal
    if opcode == 0x01:
        size = bytecode[pc]
        pc += 1
        if size == 1:
            val = struct.unpack_from('<b', bytecode, pc)[0]
            pc += 1
        elif size == 2:
            val = struct.unpack_from('<h', bytecode, pc)[0]
            pc += 2
        elif size == 4:
            val = struct.unpack_from('<i', bytecode, pc)[0]
            pc += 4
        else:
            val = 0
        return val, pc

    # Register-based ops: LOAD_INPUT, STORE_OUTPUT, PEEK, JMP, RESTRICT_EXEC
    # These use a single raw byte operand (register index or address)
    if opcode in (0x40, 0x41, 0x08, 0x30, 0x2F):
        val = bytecode[pc]
        return val, pc + 1

    # PUSH_F32 (0x42): 4-byte IEEE 754 float
    if opcode == 0x42:
        val = struct.unpack_from('<f', bytecode, pc)[0]
        return val, pc + 4

    # PUSH_I8 / PUSH_I16 / PUSH_I32 (typed push variants)
    if opcode == 0x43:
        val = struct.unpack_from('<b', bytecode, pc)[0]
        return val, pc + 1
    if opcode == 0x44:
        val = struct.unpack_from('<h', bytecode, pc)[0]
        return val, pc + 2
    if opcode == 0x45:
        val = struct.unpack_from('<i', bytecode, pc)[0]
        return val, pc + 4

    # Other immediate ops: single byte fallback
    val = bytecode[pc]
    return val, pc + 1


class FluxMiniVM:
    """Minimal FLUX VM for executing registry policies locally."""

    def __init__(self, bytecode: bytes, inputs: dict[str, Any] | None = None,
                 input_map: list[dict] | None = None, max_steps: int = 1000):
        # Strip FLX0 header if present
        if bytecode[:4] == b'FLX0':
            body_len = struct.unpack_from('<H', bytecode, 4)[0]
            self.bytecode = bytearray(bytecode[6:6 + body_len])
        else:
            self.bytecode = bytearray(bytecode)

        self.stack: list[int | float] = []
        self.registers = [0] * 16  # R0-R15
        self.pc = 0
        self.steps = 0
        self.max_steps = max_steps
        self.halted = False
        self.fault = None

        # Map input names to registers
        if inputs and input_map:
            for inp in input_map:
                name = inp["name"]
                reg = int(inp["register"].replace("R", ""))
                if name in inputs:
                    val = inputs[name]
                    self.registers[reg] = float(val) if isinstance(val, float) else int(val)

    def run(self) -> dict[str, Any]:
        """Execute the bytecode and return output register state."""
        while not self.halted and self.steps < self.max_steps and self.pc < len(self.bytecode):
            self.steps += 1
            opcode = self.bytecode[self.pc]
            self.pc += 1

            mnem_info = OPCODES.get(opcode)
            if mnem_info is None:
                self.fault = f"Unknown opcode: 0x{opcode:02X}"
                break
            mnem = mnem_info[0]

            # Read immediate operand if needed
            operand = None
            if opcode in IMMEDIATE_OPS:
                operand, self.pc = _read_operand(self.bytecode, self.pc)

            try:
                self._exec(mnem, operand)
            except Exception as e:
                self.fault = str(e)
                break

        return {
            "registers": {f"R{i}": v for i, v in enumerate(self.registers)},
            "stack_depth": len(self.stack),
            "steps": self.steps,
            "halted": self.halted,
            "fault": self.fault,
        }

    def _exec(self, mnem: str, operand):
        """Execute a single instruction."""
        s = self.stack

        if mnem == "NOP":
            pass
        elif mnem == "PUSH":
            s.append(operand)
        elif mnem == "POP":
            s.pop()
        elif mnem == "DUP":
            s.append(s[-1])
        elif mnem == "SWAP":
            s[-1], s[-2] = s[-2], s[-1]
        elif mnem == "OVER":
            s.append(s[-2])
        elif mnem == "ROT":
            s[-3], s[-2], s[-1] = s[-2], s[-1], s[-3]
        elif mnem == "CLEAR":
            s.clear()
        elif mnem == "PEEK":
            s.append(s[operand])
        elif mnem == "DEPTH":
            s.append(len(s))
        # Arithmetic
        elif mnem == "ADD":
            b, a = s.pop(), s.pop(); s.append(a + b)
        elif mnem == "SUB":
            b, a = s.pop(), s.pop(); s.append(a - b)
        elif mnem == "MUL":
            b, a = s.pop(), s.pop(); s.append(a * b)
        elif mnem == "DIV":
            b, a = s.pop(), s.pop(); s.append(a // b)
        elif mnem == "MOD":
            b, a = s.pop(), s.pop(); s.append(a % b)
        elif mnem == "EXP":
            b, a = s.pop(), s.pop(); s.append(a ** b)
        elif mnem == "NEG":
            s.append(-s.pop())
        elif mnem == "INC":
            s.append(s.pop() + 1)
        elif mnem == "DEC":
            s.append(s.pop() - 1)
        elif mnem == "ABS":
            s.append(abs(s.pop()))
        # Comparison
        elif mnem == "EQ":
            b, a = s.pop(), s.pop(); s.append(1 if a == b else 0)
        elif mnem == "NEQ":
            b, a = s.pop(), s.pop(); s.append(1 if a != b else 0)
        elif mnem == "LT":
            b, a = s.pop(), s.pop(); s.append(1 if a < b else 0)
        elif mnem == "GT":
            b, a = s.pop(), s.pop(); s.append(1 if a > b else 0)
        elif mnem == "LTE":
            b, a = s.pop(), s.pop(); s.append(1 if a <= b else 0)
        elif mnem == "GTE":
            b, a = s.pop(), s.pop(); s.append(1 if a >= b else 0)
        elif mnem == "ISZERO":
            s.append(1 if s.pop() == 0 else 0)
        elif mnem == "WITHIN":
            mx, mn, v = s.pop(), s.pop(), s.pop(); s.append(1 if mn <= v <= mx else 0)
        # Logical
        elif mnem == "AND":
            b, a = s.pop(), s.pop(); s.append(a & b)
        elif mnem == "OR":
            b, a = s.pop(), s.pop(); s.append(a | b)
        elif mnem == "XOR":
            b, a = s.pop(), s.pop(); s.append(a ^ b)
        elif mnem == "NOT":
            s.append(~s.pop())
        # I/O
        elif mnem == "LOAD_INPUT":
            s.append(self.registers[operand])
        elif mnem == "STORE_OUTPUT":
            self.registers[operand] = s.pop()
        elif mnem == "PUSH_F32":
            s.append(operand)
        elif mnem == "PUSH_I8":
            s.append(operand)
        elif mnem == "PUSH_I16":
            s.append(operand)
        elif mnem == "PUSH_I32":
            s.append(operand)
        elif mnem == "ASSERT":
            if not s.pop():
                self.fault = "Assertion failed"
                self.halted = True
        # Control
        elif mnem == "HALT":
            self.halted = True
        elif mnem == "JMP":
            self.pc = operand
        else:
            self.fault = f"Unimplemented opcode: {mnem}"
            self.halted = True


# ----------------------------------------------------------------------
# Bytecode assembly helpers (for building example policies)
# ----------------------------------------------------------------------

def assemble(bytecode_body: bytes) -> bytes:
    """Wrap a bytecode body in an FLX0 header."""
    result = bytearray(b'FLX0')
    result.extend(struct.pack('<H', len(bytecode_body)))
    result.extend(bytecode_body)
    return bytes(result)


# ----------------------------------------------------------------------
# CLI Commands
# ----------------------------------------------------------------------

def cmd_install(args):
    """Install a policy from the remote registry."""
    store = PolicyStore()
    print(f"⬇ Installing '{args.policy}' from FLUX registry...")
    try:
        policy = store.install(args.policy)
        print(f"✅ Installed {policy['name']} v{policy['version']}")
        print(f"   {policy['description']}")
        print(f"   Bytecode: {policy['bytecode_size']} bytes")
        print(f"   Location: {store.policy_dir / f'{args.policy}.json'}")
    except Exception as e:
        print(f"❌ Install failed: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_publish(args):
    """Validate and publish a .bin file to the registry."""
    path = Path(args.file)
    if not path.exists():
        print(f"❌ File not found: {path}", file=sys.stderr)
        sys.exit(1)

    # Read raw bytecode
    with open(path, 'rb') as f:
        data = f.read()

    # Validate
    print(f"🔍 Validating bytecode ({len(data)} bytes)...")
    try:
        info = validate_bytecode(data)
    except BytecodeValidationError as e:
        print(f"❌ Validation failed: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"   ✅ Valid FLX0 bytecode")
    print(f"   Instructions: {info['instruction_count']}")
    print(f"   Body size: {info['body_size']} bytes")

    # Compute hash
    full_hash = compute_hash(data)
    print(f"   SHA-256: {full_hash}")

    # Determine policy name
    name = args.name or path.stem

    # Check conservation params
    max_steps = args.max_steps or 100
    memory_budget = args.memory_budget or 256

    # Conservation laws enforced
    conservation_laws = []
    if max_steps:
        conservation_laws.append(f"max_steps={max_steps}")
    if memory_budget:
        conservation_laws.append(f"memory_budget={memory_budget}")
    cons_str = ", ".join(conservation_laws) if conservation_laws else "none"

    # Build manifest
    author = args.author or getpass.getuser()
    version = args.version or "0.1.0"
    description = args.description or f"FLUX policy: {name}"
    tags = args.tags.split(",") if args.tags else [name]

    policy = {
        "name": name,
        "version": version,
        "description": description,
        "author": author,
        "bytecode": base64.b64encode(data).decode(),
        "bytecode_size": len(data),
        "bytecode_hash": full_hash,
        "source": f"{name}.flx",
        "inputs": [],
        "outputs": [],
        "conservation": {
            "max_steps": max_steps,
            "memory_budget": memory_budget,
        },
        "conservation_laws_enforced": conservation_laws,
        "conformance": f"validated on flux-registry 0.2.0 ({time.strftime('%Y-%m-%d')})",
        "tags": tags,
        "license": args.license or "MIT",
    }

    # Publish to local registry
    store = PolicyStore()
    registry_dir = Path(args.registry_dir) if args.registry_dir else None

    print(f"\n📦 Publishing '{name}' v{version}...")
    print(f"   Author: {author}")
    print(f"   Conservation: {cons_str}")
    print(f"   Tags: {', '.join(tags)}")

    policy_path = store.publish(policy, registry_dir=registry_dir)
    print(f"\n✅ Published to {policy_path}")
    print(f"   Policy: {name} v{version}")
    print(f"   Bytecode: {len(data)} bytes, {info['instruction_count']} instructions")
    print(f"   Hash: {full_hash[:32]}...")


def cmd_search(args):
    """Search the registry by query."""
    store = PolicyStore()
    try:
        results = store.search(args.query)
    except Exception as e:
        print(f"❌ Search failed: {e}", file=sys.stderr)
        sys.exit(1)

    if not results:
        print(f"No policies found for '{args.query}'")
        return

    print(f"🔍 Found {len(results)} polic{'y' if len(results) == 1 else 'ies'} matching '{args.query}':\n")
    print(f"  {'NAME':<25} {'VERSION':<10} {'SIZE':<8} DESCRIPTION")
    print(f"  {'─' * 25} {'─' * 10} {'─' * 8} {'─' * 40}")
    for p in results:
        size = str(p.get("bytecode_size", "?"))
        print(f"  {p['name']:<25} {p.get('version', '?'):<10} {size:<8} {p.get('description', '')[:40]}")


def cmd_list(args):
    """List policies (local or remote)."""
    store = PolicyStore()
    if args.remote:
        print("📡 Remote registry policies:\n")
        try:
            policies = store.list_remote()
        except Exception as e:
            print(f"❌ Failed to fetch registry: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        installed = store.list_installed()
        if not installed:
            print("No policies installed. Use 'flux install <name>' or 'flux list --remote'.")
            return
        print("📦 Installed policies:\n")
        policies = installed

    # Table header
    print(f"  {'NAME':<25} {'VERSION':<10} {'SIZE':<8} DESCRIPTION")
    print(f"  {'─' * 25} {'─' * 10} {'─' * 8} {'─' * 40}")
    for p in policies:
        size = str(p.get("bytecode_size", "?"))
        print(f"  {p['name']:<25} {p.get('version', '?'):<10} {size:<8} {p.get('description', '')[:40]}")


def cmd_info(args):
    """Show detailed info about a policy."""
    store = PolicyStore()
    try:
        policy = store.get(args.policy)
    except FileNotFoundError:
        # Try remote
        try:
            policies = store.list_remote()
            if any(p["name"] == args.policy for p in policies):
                print(f"Policy '{args.policy}' exists in registry but is not installed.")
                print(f"Run: flux install {args.policy}")
                return
        except Exception:
            pass
        print(f"❌ Policy '{args.policy}' not found.", file=sys.stderr)
        sys.exit(1)

    print(f"  Name:     {policy['name']}")
    print(f"  Version:  {policy['version']}")
    print(f"  Author:   {policy.get('author', 'unknown')}")
    print(f"  Source:   {policy.get('source', 'unknown')}")
    print(f"  License:  {policy.get('license', 'MIT')}")
    print()
    print(f"  {policy['description']}")
    print()

    print("  Inputs:")
    for inp in policy.get("inputs", []):
        desc = inp.get("description", "")
        print(f"    {inp['register']}: {inp['name']} ({inp['type']}) — {desc}")

    print("  Outputs:")
    for out in policy.get("outputs", []):
        vals = out.get("values", {})
        desc = out.get("description", "")
        val_str = f" [{', '.join(f'{k}={v}' for k,v in vals.items())}]" if vals else ""
        print(f"    {out['register']}: {out['name']} ({out['type']}){val_str} — {desc}")

    print()
    cons = policy.get("conservation", {})
    print(f"  Conservation: max_steps={cons.get('max_steps', '?')}, "
          f"memory_budget={cons.get('memory_budget', '?')} bytes")
    print(f"  Bytecode:     {policy.get('bytecode_size', '?')} bytes")
    print(f"  Hash:         {policy.get('bytecode_hash', '?')[:32]}...")
    print(f"  Conformance:  {policy.get('conformance', '?')}")


def cmd_run(args):
    """Run a policy with given inputs."""
    store = PolicyStore()

    # Auto-install if not present
    if not store.is_installed(args.policy):
        print(f"⚠ '{args.policy}' not installed. Auto-installing...")
        store.install(args.policy)

    policy = store.get(args.policy)
    bytecode = base64.b64decode(policy["bytecode"])

    # Parse inputs
    inputs = {}
    for kv in args.input or []:
        key, _, val = kv.partition("=")
        try:
            inputs[key] = float(val) if "." in val else int(val)
        except ValueError:
            inputs[key] = val

    # Validate required inputs
    input_map = policy.get("inputs", [])
    for inp in input_map:
        if inp["name"] not in inputs:
            print(f"⚠ Missing input '{inp['name']}' ({inp['register']}), using 0")
            inputs[inp["name"]] = 0

    # Get conservation limits
    cons = policy.get("conservation", {})
    max_steps = cons.get("max_steps", 1000)

    # Run
    vm = FluxMiniVM(bytecode, inputs, input_map, max_steps=max_steps)
    result = vm.run()

    if result["fault"]:
        print(f"❌ Execution fault: {result['fault']}", file=sys.stderr)
        sys.exit(1)

    # Decode outputs
    output_map = policy.get("outputs", [])
    print("Outputs:")
    for out in output_map:
        reg_name = out["register"]
        reg_idx = int(reg_name.replace("R", ""))
        raw_val = result["registers"].get(reg_name, 0)
        raw_int = int(raw_val)

        vals = out.get("values", {})
        if vals:
            label = vals.get(str(raw_int), str(raw_int))
            print(f"  {out['name']} = {label}")
        else:
            print(f"  {out['name']} = {raw_val}")

    if args.verbose:
        print(f"\nSteps: {result['steps']}, Stack depth: {result['stack_depth']}")


def cmd_remove(args):
    """Remove an installed policy."""
    store = PolicyStore()
    if store.remove(args.policy):
        print(f"🗑 Removed '{args.policy}'")
    else:
        print(f"⚠ '{args.policy}' was not installed", file=sys.stderr)


def cmd_update_index(args):
    """Force-refresh the registry index cache."""
    store = PolicyStore()
    print("🔄 Updating registry index...")
    index = store.fetch_index(use_cache=False)
    print(f"✅ Registry updated — {index.get('total_policies', '?')} policies available")


# ----------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flux",
        description="FLUX Registry — install and run pre-compiled agent policies",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # install
    p_install = sub.add_parser("install", help="Install a policy from the registry")
    p_install.add_argument("policy", help="Policy name (e.g. deadband-controller)")
    p_install.set_defaults(func=cmd_install)

    # publish
    p_publish = sub.add_parser("publish", help="Validate and publish a .bin policy to the registry")
    p_publish.add_argument("file", help="Path to .bin bytecode file")
    p_publish.add_argument("--name", help="Policy name (default: filename stem)")
    p_publish.add_argument("--version", help="Version string (default: 0.1.0)")
    p_publish.add_argument("--author", help="Author name (default: current user)")
    p_publish.add_argument("--description", "-d", help="Policy description")
    p_publish.add_argument("--tags", help="Comma-separated tags (e.g. iot,budget)")
    p_publish.add_argument("--max-steps", type=int, help="Max VM steps (default: 100)")
    p_publish.add_argument("--memory-budget", type=int, help="Memory budget in bytes (default: 256)")
    p_publish.add_argument("--license", help="License (default: MIT)")
    p_publish.add_argument("--registry-dir", help="Path to registry repo root")
    p_publish.set_defaults(func=cmd_publish)

    # search
    p_search = sub.add_parser("search", help="Search the registry")
    p_search.add_argument("query", help="Search query (matches name, tags, description)")
    p_search.set_defaults(func=cmd_search)

    # list
    p_list = sub.add_parser("list", help="List policies")
    p_list.add_argument("--remote", "-r", action="store_true", help="List remote registry")
    p_list.set_defaults(func=cmd_list)

    # info
    p_info = sub.add_parser("info", help="Show details about a policy")
    p_info.add_argument("policy", help="Policy name")
    p_info.set_defaults(func=cmd_info)

    # run
    p_run = sub.add_parser("run", help="Run a policy with inputs")
    p_run.add_argument("policy", help="Policy name")
    p_run.add_argument("--input", "-i", action="append", help="Input as key=value (e.g. temperature=72)")
    p_run.add_argument("--verbose", "-v", action="store_true", help="Show execution stats")
    p_run.set_defaults(func=cmd_run)

    # remove
    p_remove = sub.add_parser("remove", help="Remove an installed policy")
    p_remove.add_argument("policy", help="Policy name")
    p_remove.set_defaults(func=cmd_remove)

    # update-index
    p_update = sub.add_parser("update-index", help="Refresh the local registry cache")
    p_update.set_defaults(func=cmd_update_index)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
