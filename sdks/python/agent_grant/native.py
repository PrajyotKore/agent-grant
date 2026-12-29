import base64
import copy
import functools
import hashlib
import inspect
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - allows syntax/CLI usage without optional extra
    InvalidSignature = Exception
    serialization = None
    ed25519 = None
    _HAS_CRYPTOGRAPHY = False

GENESIS_HASH = "sha256:" + ("0" * 64)


def _require_cryptography() -> None:
    if not _HAS_CRYPTOGRAPHY:
        raise ImportError(
            "Native cryptographic operations require the 'cryptography' package: "
            "pip install cryptography>=42.0.0"
        )


def canonical_json(value: Any) -> str:
    """Deterministically serialize JSON with lexicographically sorted keys and no extra whitespace."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def sha256_hex(data: Any) -> str:
    raw = data if isinstance(data, (bytes, bytearray)) else (
        data.encode("utf-8") if isinstance(data, str) else canonical_json(data).encode("utf-8")
    )
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def random_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def generate_key_pair(kid: Optional[str] = None) -> Dict[str, str]:
    """Generate an Ed25519 key pair encoded as SPKI/PKCS8 PEM strings."""
    _require_cryptography()
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return {
        "kid": kid or random_id("key"),
        "publicKey": pub_pem,
        "privateKey": priv_pem,
    }


def sign_object(obj: Dict[str, Any], private_key_pem: str, sig_field: str = "sig") -> str:
    _require_cryptography()
    clone = {k: v for k, v in obj.items() if k != sig_field}
    payload = canonical_json(clone).encode("utf-8")
    priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    sig_bytes = priv.sign(payload)
    return "ed25519:" + base64.b64encode(sig_bytes).decode("ascii")


def verify_object(obj: Dict[str, Any], public_key_pem: str, sig_field: str = "sig") -> bool:
    _require_cryptography()
    raw_sig = obj.get(sig_field) if isinstance(obj, dict) else None
    if not isinstance(raw_sig, str) or not raw_sig.startswith("ed25519:"):
        return False
    clone = {k: v for k, v in obj.items() if k != sig_field}
    payload = canonical_json(clone).encode("utf-8")
    try:
        sig_bytes = base64.b64decode(raw_sig[len("ed25519:"):], validate=True)
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        pub.verify(sig_bytes, payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def scope_matches(pattern: str, action: str) -> bool:
    if pattern == "*":
        return True
    if pattern == action:
        return True
    if pattern.endswith("*"):
        return action.startswith(pattern[:-1])
    return False


def _is_allow_subset(parent_allow: Sequence[str], child_allow: Sequence[str]) -> bool:
    if not isinstance(child_allow, list) or len(child_allow) == 0:
        return False
    return all(any(scope_matches(p, c) for p in parent_allow) for c in child_allow)


def _preserves_rules(parent_rules: Sequence[str], child_rules: Sequence[str]) -> bool:
    return all(any(scope_matches(c, p) for c in child_rules) for p in parent_rules)


def _are_constraints_attenuated(parent: Dict[str, Any], child: Dict[str, Any]) -> bool:
    for key, p_val in (parent or {}).items():
        if key not in (child or {}):
            return False
        c_val = child[key]
        if isinstance(p_val, (int, float)) and not isinstance(p_val, bool):
            if not isinstance(c_val, (int, float)) or isinstance(c_val, bool) or c_val > p_val:
                return False
        elif isinstance(p_val, list):
            if not isinstance(c_val, list) or not all(item in p_val for item in c_val):
                return False
    return True


def mint(
    *,
    sub: str,
    actor: Dict[str, str],
    aud: str,
    allow: List[str],
    deny: Optional[List[str]] = None,
    require_approval: Optional[List[str]] = None,
    constraints: Optional[Dict[str, Any]] = None,
    ttl_seconds: int = 900,
    now: Optional[int] = None,
    issuer_key_pair: Dict[str, str],
) -> Dict[str, Any]:
    """Mint a root delegated grant signed with Ed25519."""
    if not sub or not actor.get("id") or not actor.get("role") or not aud or not allow:
        raise ValueError("mint requires sub, actor{id,role}, aud, and non-empty allow[]")

    ts_now = int(time.time()) if now is None else int(now)
    grant: Dict[str, Any] = {
        "version": "0.1",
        "grant_id": random_id("gr"),
        "parent_grant_id": None,
        "parent_sig_sha256": None,
        "sub": sub,
        "act": [{"id": actor["id"], "role": actor["role"]}],
        "aud": aud,
        "allow": list(allow),
        "deny": list(deny or []),
        "constraints": copy.deepcopy(constraints or {}),
        "iat": ts_now,
        "exp": ts_now + int(ttl_seconds),
        "issuer": issuer_key_pair["kid"],
    }
    if require_approval:
        grant["require_approval"] = list(require_approval)
    grant["sig"] = sign_object(grant, issuer_key_pair["privateKey"], "sig")
    return grant


def attenuate(
    *,
    parent_grant: Dict[str, Any],
    delegate_actor: Dict[str, str],
    allow: Optional[List[str]] = None,
    deny: Optional[List[str]] = None,
    require_approval: Optional[List[str]] = None,
    constraints: Optional[Dict[str, Any]] = None,
    exp: Optional[int] = None,
    now: Optional[int] = None,
    issuer_key_pair: Dict[str, str],
) -> Dict[str, Any]:
    """Attenuate a parent grant for a downstream agent while enforcing monotonic narrowing."""
    if not delegate_actor.get("id") or not delegate_actor.get("role"):
        raise ValueError("attenuate requires delegate_actor{id,role}")

    next_allow = list(allow) if allow is not None else list(parent_grant["allow"])
    next_deny = list(dict.fromkeys([*parent_grant.get("deny", []), *(deny or [])]))
    parent_approval = parent_grant.get("require_approval", [])
    next_approval = list(dict.fromkeys([*parent_approval, *(require_approval or [])]))
    next_constraints = (
        copy.deepcopy(constraints)
        if constraints is not None
        else copy.deepcopy(parent_grant.get("constraints", {}))
    )
    next_exp = parent_grant["exp"] if exp is None else int(exp)
    ts_now = int(time.time()) if now is None else int(now)

    if not _is_allow_subset(parent_grant["allow"], next_allow):
        raise ValueError("Attenuation rejected: child allow scopes exceed parent grant")
    if not _preserves_rules(parent_grant.get("deny", []), next_deny):
        raise ValueError("Attenuation rejected: child dropped inherited deny rule")
    if not _preserves_rules(parent_approval, next_approval):
        raise ValueError("Attenuation rejected: child dropped inherited require_approval rule")
    if not _are_constraints_attenuated(parent_grant.get("constraints", {}), next_constraints):
        raise ValueError("Attenuation rejected: child loosened parent constraints")
    if next_exp > parent_grant["exp"]:
        raise ValueError("Attenuation rejected: child exp exceeds parent exp")

    grant: Dict[str, Any] = {
        "version": "0.1",
        "grant_id": random_id("gr"),
        "parent_grant_id": parent_grant["grant_id"],
        "parent_sig_sha256": sha256_hex(parent_grant["sig"]),
        "sub": parent_grant["sub"],
        "act": [*parent_grant["act"], {"id": delegate_actor["id"], "role": delegate_actor["role"]}],
        "aud": parent_grant["aud"],
        "allow": next_allow,
        "deny": next_deny,
        "constraints": next_constraints,
        "iat": ts_now,
        "exp": next_exp,
        "issuer": issuer_key_pair["kid"],
    }
    if next_approval:
        grant["require_approval"] = next_approval
    grant["sig"] = sign_object(grant, issuer_key_pair["privateKey"], "sig")
    return grant


def verify_grant_chain(
    chain: List[Dict[str, Any]],
    trusted_keys: Dict[str, str],
    expected_aud: Optional[str] = None,
    revoked_grant_ids: Optional[Iterable[str]] = None,
    now: Optional[int] = None,
    max_clock_skew_seconds: int = 30,
) -> Dict[str, Any]:
    """Verify an ordered grant chain [root, ..., leaf] natively in Python."""
    if not isinstance(chain, list) or len(chain) == 0:
        return {"valid": False, "error": "Grant chain is empty"}

    ts_now = int(time.time()) if now is None else int(now)
    revoked_set: Set[str] = set(revoked_grant_ids or [])

    for i, grant in enumerate(chain):
        pub_key = trusted_keys.get(grant.get("issuer", ""))
        if not pub_key:
            return {"valid": False, "error": f"Unknown issuer key: {grant.get('issuer')}"}
        if not verify_object(grant, pub_key, "sig"):
            return {"valid": False, "error": f"Invalid signature on grant {grant.get('grant_id')}"}

        gid = grant.get("grant_id")
        parent_gid = grant.get("parent_grant_id")
        if gid in revoked_set or (parent_gid and parent_gid in revoked_set):
            rev_id = gid if gid in revoked_set else parent_gid
            return {"valid": False, "error": f"Grant revoked: {rev_id}"}

        iat = grant.get("iat")
        exp = grant.get("exp")
        if not isinstance(iat, int) or isinstance(iat, bool) or not isinstance(exp, int) or isinstance(exp, bool):
            return {"valid": False, "error": f"Invalid timestamps on grant {gid}"}
        if exp < iat:
            return {"valid": False, "error": f"Grant exp precedes iat: {gid}"}
        if iat > ts_now + max_clock_skew_seconds:
            return {"valid": False, "error": f"Grant iat is in the future: {gid}"}
        if exp <= ts_now:
            return {"valid": False, "error": f"Grant expired: {gid}"}
        if expected_aud and grant.get("aud") != expected_aud:
            return {"valid": False, "error": f"Audience mismatch on {gid}: got {grant.get('aud')}"}

        if i == 0:
            if parent_gid is not None:
                return {"valid": False, "error": "Root grant must have parent_grant_id = null"}
        else:
            parent = chain[i - 1]
            if parent_gid != parent["grant_id"]:
                return {"valid": False, "error": f"Broken parent_grant_id link at {gid}"}
            if grant.get("parent_sig_sha256") != sha256_hex(parent["sig"]):
                return {"valid": False, "error": f"Broken parent_sig_sha256 link at {gid}"}
            if grant.get("sub") != parent.get("sub") or grant.get("aud") != parent.get("aud"):
                return {"valid": False, "error": f"Principal or audience drift at {gid}"}
            if not _is_allow_subset(parent.get("allow", []), grant.get("allow", [])):
                return {"valid": False, "error": f"Scope widening detected at {gid}"}
            if not _preserves_rules(parent.get("deny", []), grant.get("deny", [])):
                return {"valid": False, "error": f"Deny rule dropped at {gid}"}
            if not _preserves_rules(parent.get("require_approval", []), grant.get("require_approval", [])):
                return {"valid": False, "error": f"Approval rule dropped at {gid}"}
            if not _are_constraints_attenuated(parent.get("constraints", {}), grant.get("constraints", {})):
                return {"valid": False, "error": f"Constraint loosening detected at {gid}"}
            if exp > parent["exp"]:
                return {"valid": False, "error": f"Expiry extension detected at {gid}"}
            if len(grant.get("act", [])) != len(parent.get("act", [])) + 1:
                return {"valid": False, "error": f"Invalid actor chain length at {gid}"}

    return {"valid": True, "leaf": chain[-1]}


def verify_ledger_chain(receipts: List[Dict[str, Any]], trusted_gate_keys: Dict[str, str]) -> Dict[str, Any]:
    """Verify hash chaining and Ed25519 signatures over a receipt ledger."""
    if not isinstance(receipts, list):
        return {"valid": False, "error": "Receipts must be a list"}

    expected_prev = GENESIS_HASH
    for idx, rc in enumerate(receipts):
        if rc.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "index": idx,
                "receipt_id": rc.get("receipt_id"),
                "error": f"Hash chain break at index {idx}",
            }
        pub_key = trusted_gate_keys.get(rc.get("gate_id", ""))
        if not pub_key:
            return {
                "valid": False,
                "index": idx,
                "receipt_id": rc.get("receipt_id"),
                "error": f"Unknown gate key: {rc.get('gate_id')}",
            }
        if not verify_object(rc, pub_key, "gate_sig"):
            return {
                "valid": False,
                "index": idx,
                "receipt_id": rc.get("receipt_id"),
                "error": f"Invalid gate_sig on {rc.get('receipt_id')}",
            }
        expected_prev = sha256_hex(rc)

    return {"valid": True, "count": len(receipts), "head_hash": expected_prev}


def check_constraints(constraints: Dict[str, Any], params: Dict[str, Any]) -> Tuple[bool, str]:
    c = constraints or {}
    p = params or {}
    if "max_rows" in c and p.get("limit") is not None and p["limit"] > c["max_rows"]:
        return False, f"limit={p['limit']} exceeds max_rows={c['max_rows']}"
    if "max_spend_usd" in c and p.get("amount_usd") is not None and p["amount_usd"] > c["max_spend_usd"]:
        return False, f"amount_usd={p['amount_usd']} exceeds max_spend_usd={c['max_spend_usd']}"
    if isinstance(c.get("allowed_tables"), list) and p.get("table") is not None:
        if p["table"] not in c["allowed_tables"]:
            return False, f"table={p['table']} is not in allowed_tables"
    if isinstance(c.get("allowed_repos"), list) and p.get("repo") is not None:
        if p["repo"] not in c["allowed_repos"]:
            return False, f"repo={p['repo']} is not in allowed_repos"
    return True, "Constraints satisfied"


class PythonReceiptLedger:
    """In-memory Ed25519 hash-chained receipt ledger for Python tools and decorators."""

    def __init__(self, gate_key_pair: Dict[str, str]):
        self.gate_key_pair = gate_key_pair
        self.receipts: List[Dict[str, Any]] = []

    def append(
        self,
        *,
        grant_id: str,
        sub: str,
        actor_chain: List[str],
        action: str,
        request_payload: Any,
        response_payload: Any,
        decision: str,
        reason: str,
    ) -> Dict[str, Any]:
        prev_hash = GENESIS_HASH if not self.receipts else sha256_hex(self.receipts[-1])
        receipt = {
            "version": "0.1",
            "receipt_id": random_id("rc"),
            "prev_hash": prev_hash,
            "grant_id": grant_id,
            "sub": sub,
            "actor_chain": actor_chain,
            "action": action,
            "request_sha256": sha256_hex(request_payload),
            "response_sha256": sha256_hex(response_payload),
            "decision": decision,
            "reason": reason,
            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "gate_id": self.gate_key_pair["kid"],
        }
        receipt["gate_sig"] = sign_object(receipt, self.gate_key_pair["privateKey"], "gate_sig")
        self.receipts.append(receipt)
        return receipt


def require_grant(
    *,
    action: str,
    trusted_keys: Dict[str, str],
    aud: str,
    ledger: Optional[PythonReceiptLedger] = None,
    revoked_grant_ids: Optional[Set[str]] = None,
    param_extractor: Optional[Callable[..., Dict[str, Any]]] = None,
    chain_arg: str = "grant_chain",
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """
    Decorator for LangGraph, CrewAI, or custom Python tool functions.
    Validates `grant_chain` (passed via kwarg or `_meta["agent_grant"]`),
    enforces scopes/constraints, logs an optional signed receipt, and blocks unauthorized calls.
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(fn)
        accepts_chain = chain_arg in sig.parameters
        accepts_meta = "_meta" in sig.parameters

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            chain = kwargs.get(chain_arg)
            if chain is None and isinstance(kwargs.get("_meta"), dict):
                chain = kwargs["_meta"].get("agent_grant")

            call_kwargs = dict(kwargs)
            if not accepts_chain:
                call_kwargs.pop(chain_arg, None)
            if not accepts_meta:
                call_kwargs.pop("_meta", None)

            params = param_extractor(*args, **call_kwargs) if param_extractor else call_kwargs
            check = verify_grant_chain(
                chain=chain or [],
                trusted_keys=trusted_keys,
                expected_aud=aud,
                revoked_grant_ids=revoked_grant_ids,
            )

            leaf = chain[-1] if isinstance(chain, list) and chain else None
            actor_chain = (
                [leaf["sub"], *[a["id"] for a in leaf.get("act", [])]]
                if leaf
                else ["unknown"]
            )

            def _record(decision: str, reason: str, resp_payload: Any) -> None:
                if ledger is not None:
                    ledger.append(
                        grant_id=leaf["grant_id"] if leaf else "unknown",
                        sub=leaf["sub"] if leaf else "unknown",
                        actor_chain=actor_chain,
                        action=action,
                        request_payload={"action": action, "params": params},
                        response_payload=resp_payload,
                        decision=decision,
                        reason=reason,
                    )

            if not check["valid"]:
                _record("DENY", check["error"], {"error": check["error"]})
                raise PermissionError(check["error"])

            leaf = check["leaf"]
            if any(scope_matches(p, action) for p in leaf.get("deny", [])):
                reason = f"Action denied by explicit deny rule: {action}"
                _record("DENY", reason, {"error": reason})
                raise PermissionError(reason)

            if not any(scope_matches(p, action) for p in leaf.get("allow", [])):
                reason = f"Action not permitted by grant allow scopes: {action}"
                _record("DENY", reason, {"error": reason})
                raise PermissionError(reason)

            ok, reason = check_constraints(leaf.get("constraints", {}), params)
            if not ok:
                _record("DENY", reason, {"error": reason})
                raise PermissionError(reason)

            result = fn(*args, **call_kwargs)
            _record("ALLOW", "Grant verified and constraints satisfied", result)
            return result

        return wrapper

    return decorator
