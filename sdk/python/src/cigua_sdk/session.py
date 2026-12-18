"""Session claims (ADR-0044, stdlib only): a session id the agent cannot choose.

The guard keeps information-flow state, plans, approvals and session-bound
grants per (agent, session). A session id the agent sends itself lets a
hijacked agent start a clean session, so the guard counts it only when the
AgentPolicy sets sessionSource: client. Instead, the framework hook (code
outside the model's control) signs the session it runs:

    from cigua_sdk.scan import CiguaScan
    from cigua_sdk.session import SessionSigner
    signer = SessionSigner.from_env()   # CIGUA_SESSION_KEY, CIGUA_SESSION_KEY_ID
    cigua = CiguaScan(api, api_key=key, agent=spiffe_id, session=task_id, session_signer=signer)

Every request with a session then carries X-Cigua-Session-Claim. The guard
verifies it with the key of the same id (its -session-keys directory) when
the agent's AgentPolicy names that key in spec.sessionKeys.

A claim is a compact JWS (RFC 7515) signed with HMAC-SHA256:
header {"alg":"HS256","kid":KEY_ID,"typ":"cigua-session+jwt"}, payload
{"exp","iat","sid","sub"}; sub is the agent's SPIFFE id, sid the session.
A sub-agent's claim also names the task that started it (B235): act, the
RFC 8693 actor claim, holds the parent's agent and session
({"sub": PARENT_AGENT, "sid": PARENT_SESSION}), and txn the root session
(OAuth Transaction Tokens). A grandchild's claim nests the earlier actors
inside act (B303): each one's flow state counts too, at most MAX_ACTORS in
all. The guard counts a parent session only when it is signed this way (or
under the AgentPolicy's sessionSource: client).
Keep the key where the model cannot read it (not in the prompt, tools or
files it can open).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import unicodedata
from typing import Mapping, Sequence

CLAIM_HEADER = "X-Cigua-Session-Claim"
PARENT_HEADER = "X-Cigua-Parent-Session"  # the client's own; the claim's act takes its place
CLAIM_TYPE = "cigua-session+jwt"
MIN_KEY_LEN = 32  # the hash output length (RFC 2104 §3); the guard refuses shorter keys
MAX_TTL = 24 * 3600  # the guard refuses a claim that expires further ahead
MAX_SESSION_LEN = 1024  # bytes of UTF-8
MAX_ACTORS = 4  # the parent and three earlier actors; the guard refuses a longer act chain
# The form of a key id, as the guard takes it (sdk/testdata/session-claims.json,
# key_name, B511). fullmatch: Python's $ would also match before a final newline.
KEY_NAME_PATTERN = r"^[A-Za-z0-9][-._A-Za-z0-9]*$"
_KEY_ID = re.compile(KEY_NAME_PATTERN)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _json(d: dict) -> bytes:
    return json.dumps(d, separators=(",", ":"), sort_keys=True).encode()


def check_session_id(session: str) -> None:
    """Raise ValueError unless the guard accepts session as a session id."""
    try:
        n = len(session.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("session id is not valid UTF-8") from None
    if n == 0 or n > MAX_SESSION_LEN:
        raise ValueError(f"session id must be 1 to {MAX_SESSION_LEN} bytes, got {n}")
    if any(unicodedata.category(ch) == "Cc" for ch in session):
        raise ValueError("session id contains a control character")


class SessionSigner:
    """Signs session claims with one key the guard shares.

    key: at least 32 bytes (surrounding ASCII white space is dropped, as the
    guard drops it from a key file); key_id: the key's name in the guard's key
    directory and in the AgentPolicy's sessionKeys; ttl: seconds a claim is
    valid (a fresh claim is signed for every request).
    """

    def __init__(self, key: str | bytes, key_id: str, ttl: int = 300):
        k = (key.encode() if isinstance(key, str) else bytes(key)).strip()
        if len(k) < MIN_KEY_LEN:
            raise ValueError(f"session key must be at least {MIN_KEY_LEN} bytes, got {len(k)}")
        if len(key_id) > 253 or not _KEY_ID.fullmatch(key_id):
            raise ValueError(f"session key id {key_id!r} is not a key name ({KEY_NAME_PATTERN})")
        if not 0 < ttl <= MAX_TTL:
            raise ValueError(f"ttl must be 1 to {MAX_TTL} seconds")
        self._key, self.key_id, self.ttl = k, key_id, int(ttl)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, ttl: int = 300) -> "SessionSigner | None":
        """A signer from CIGUA_SESSION_KEY and CIGUA_SESSION_KEY_ID; None when neither is set."""
        env = os.environ if environ is None else environ
        key, key_id = env.get("CIGUA_SESSION_KEY", ""), env.get("CIGUA_SESSION_KEY_ID", "")
        if not key and not key_id:
            return None
        if not key or not key_id:
            raise ValueError("set both CIGUA_SESSION_KEY and CIGUA_SESSION_KEY_ID, or neither")
        return cls(key, key_id, ttl)

    def _now(self) -> float:
        return time.time()

    def claim(self, agent: str, session: str, now: float | None = None, *,
              parent_session: str = "", parent_agent: str = "", root: str = "",
              ancestors: Sequence[tuple[str, str]] = ()) -> str:
        """The claim that agent runs session, valid for ttl seconds from now.

        parent_session names the task that started this one (a sub-agent):
        its flow state counts for this session's tool calls. parent_agent is
        its agent (default agent itself; another agent's AgentPolicy must
        name this key too). ancestors are the earlier tasks, as (agent,
        session) pairs, the parent's parent first: their flow state counts
        too (B303), so a grandchild is held by what the root read. root is
        the session at the top of the chain (default: the last ancestor's,
        else parent_session); decisions record it for search.
        """
        if not agent:
            raise ValueError("a session claim names the agent")
        check_session_id(session)
        claims: dict = {"sid": session, "sub": agent}
        if parent_session:
            if len(ancestors) >= MAX_ACTORS:
                raise ValueError(f"at most {MAX_ACTORS - 1} ancestors: the guard refuses a longer act chain")
            act: dict | None = None
            for a_agent, a_session in reversed([(parent_agent or agent, parent_session), *ancestors]):
                if not a_agent:
                    raise ValueError("an ancestor names its agent")
                check_session_id(a_session)
                act = {"sid": a_session, "sub": a_agent, **({"act": act} if act else {})}
            claims["act"] = act
            claims["txn"] = root or (ancestors[-1][1] if ancestors else parent_session)
        elif parent_agent or root or ancestors:
            raise ValueError("parent_agent, root and ancestors need parent_session")
        if root:
            check_session_id(root)
        iat = int(self._now() if now is None else now)
        claims.update(exp=iat + self.ttl, iat=iat)
        header = _b64(_json({"alg": "HS256", "kid": self.key_id, "typ": CLAIM_TYPE}))
        payload = _b64(_json(claims))
        signing_input = header + "." + payload
        sig = hmac.new(self._key, signing_input.encode("ascii"), hashlib.sha256).digest()
        return signing_input + "." + _b64(sig)
