import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


class AgentGrantCLI:
    """Thin zero-dependency Python wrapper around the agent-grant CLI."""

    def __init__(self, cli_path: str = "agent-grant"):
        self.cli_path = cli_path

    def _run(self, args: List[str]) -> Dict[str, Any]:
        proc = subprocess.run(
            ["node", self.cli_path, *args] if self.cli_path.endswith(".mjs") else [self.cli_path, *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"CLI exited {proc.returncode}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"raw": proc.stdout.strip()}

    def verify_grant(
        self,
        chain_path: str | Path,
        keys_path: str | Path,
        aud: str,
        revoked_path: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        args = [
            "verify-grant",
            "--chain", str(chain_path),
            "--keys", str(keys_path),
            "--aud", aud,
        ]
        if revoked_path:
            args.extend(["--revoked", str(revoked_path)])
        return self._run(args)

    def verify_ledger(
        self,
        ledger_path: str | Path,
        gate_keys_path: str | Path,
        ocsf_out: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        args = [
            "verify-ledger",
            "--ledger", str(ledger_path),
            "--keys", str(gate_keys_path),
        ]
        if ocsf_out:
            args.extend(["--ocsf", str(ocsf_out)])
        return self._run(args)
