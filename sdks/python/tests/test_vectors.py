import json
import sys
import unittest
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
VECTORS_DIR = REPO_ROOT / "spec" / "vectors"

if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from agent_grant import (  # noqa: E402
    PythonReceiptLedger,
    attenuate,
    generate_key_pair,
    mint,
    require_grant,
    verify_grant_chain,
    verify_ledger_chain,
)
from agent_grant.native import _HAS_CRYPTOGRAPHY  # noqa: E402


@unittest.skipUnless(_HAS_CRYPTOGRAPHY, "cryptography package is required for native SDK tests")
class NativePythonSdkTests(unittest.TestCase):
    def _load_vector(self, name: str):
        return json.loads((VECTORS_DIR / name).read_text(encoding="utf-8"))

    def test_valid_two_hop_vector(self):
        vec = self._load_vector("valid-two-hop-chain.json")
        res = verify_grant_chain(
            chain=vec["chain"],
            trusted_keys=vec["trustedKeys"],
            expected_aud=vec["expectedAud"],
            now=vec["now"],
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["leaf"]["grant_id"], vec["expected"]["leafGrantId"])

    def test_invalid_grant_vectors(self):
        for name in ("expired-grant.json", "widened-scope.json"):
            vec = self._load_vector(name)
            res = verify_grant_chain(
                chain=vec["chain"],
                trusted_keys=vec["trustedKeys"],
                expected_aud=vec["expectedAud"],
                now=vec["now"],
            )
            self.assertFalse(res["valid"])
            self.assertIn(vec["expected"]["errorContains"], res["error"])

    def test_ledger_vectors(self):
        valid_vec = self._load_vector("valid-ledger.json")
        res = verify_ledger_chain(valid_vec["receipts"], valid_vec["trustedGateKeys"])
        self.assertTrue(res["valid"])
        self.assertEqual(res["count"], valid_vec["expected"]["count"])
        self.assertEqual(res["head_hash"], valid_vec["expected"]["head_hash"])

        tampered_vec = self._load_vector("tampered-receipt.json")
        bad = verify_ledger_chain(tampered_vec["receipts"], tampered_vec["trustedGateKeys"])
        self.assertFalse(bad["valid"])
        self.assertIn(tampered_vec["expected"]["errorContains"], bad["error"])

    def test_native_mint_attenuate_and_decorator(self):
        broker_key = generate_key_pair("broker_py")
        orch_key = generate_key_pair("orch_py")
        gate_key = generate_key_pair("gate_py")
        trusted_keys = {
            broker_key["kid"]: broker_key["publicKey"],
            orch_key["kid"]: orch_key["publicKey"],
        }

        root = mint(
            sub="user:alice@acme.io",
            actor={"id": "agent:orchestrator", "role": "planner"},
            aud="mcp://finance-db",
            allow=["db.query:*"],
            deny=["db.query:drop"],
            constraints={"max_rows": 500, "allowed_tables": ["invoices_2026", "vendors"]},
            issuer_key_pair=broker_key,
        )
        worker = attenuate(
            parent_grant=root,
            delegate_actor={"id": "agent:sql-worker", "role": "reader"},
            allow=["db.query:select"],
            constraints={"max_rows": 50, "allowed_tables": ["invoices_2026"]},
            issuer_key_pair=orch_key,
        )

        ledger = PythonReceiptLedger(gate_key)

        @require_grant(
            action="db.query:select",
            trusted_keys=trusted_keys,
            aud="mcp://finance-db",
            ledger=ledger,
        )
        def run_select(table: str, limit: int = 10):
            return {"table": table, "limit": limit}

        out = run_select(table="invoices_2026", limit=10, grant_chain=[root, worker])
        self.assertEqual(out, {"table": "invoices_2026", "limit": 10})

        with self.assertRaises(PermissionError):
            run_select(table="vendors", limit=5, grant_chain=[root, worker])

        self.assertEqual(len(ledger.receipts), 2)
        self.assertTrue(
            verify_ledger_chain(ledger.receipts, {gate_key["kid"]: gate_key["publicKey"]})["valid"]
        )


if __name__ == "__main__":
    unittest.main()
