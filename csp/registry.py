"""CSP discovery registry + capability exchange (G16).

Before two agents can negotiate they must first *find* each other and confirm
they speak a compatible protocol. This module provides that distinct stage:

    register(capability)  ->  discover(dim_space)  ->  negotiate

The registry is an in-process shared bus for the Phase 1 prototype. It maps an
agent id to its advertised capability (which dimension space and protocol
version it supports) plus an opaque endpoint handle used to reach the agent.
Real cross-process transport (sockets/RPC) is Member A's Phase 2 work (G1); the
API here is deliberately transport-agnostic so it can be backed by a network
later without changing callers.

Capability exchange is the *first* line of the dim_space defence: peers that do
not share a known, matching dimension space are simply never discovered, so an
incompatible pairing never even reaches ADVERTISE (where the negotiation engine
enforces the same rule again as defence in depth).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

try:
    from .protocol import DIM_SPACE_ID, KNOWN_DIM_SPACES
except ImportError:  # running as a plain script from inside csp/
    from protocol import DIM_SPACE_ID, KNOWN_DIM_SPACES  # type: ignore

PROTOCOL_VERSION = "csp/1.0"


@dataclass
class Capability:
    """What an agent announces about itself at discovery time.

    This is public, non-sensitive metadata only - it never contains the agent's
    private model. The endpoint is an opaque handle (in-process: the agent
    object; over a network: an address) the caller uses to start a handshake.
    """
    agent_id: int
    dim_space: str
    protocol_version: str = PROTOCOL_VERSION
    role: str = ""                       # optional human label, e.g. "throughput"
    endpoint: Optional[Any] = None       # opaque; how to reach this agent

    @classmethod
    def from_agent(cls, model: Any, role: str = "",
                   endpoint: Optional[Any] = None) -> "Capability":
        """Build a capability from anything exposing .agent_id and .dim_space
        (e.g. an IntentModel). Defaults the endpoint to the model itself."""
        return cls(
            agent_id=getattr(model, "agent_id"),
            dim_space=getattr(model, "dim_space", DIM_SPACE_ID),
            role=role,
            endpoint=endpoint if endpoint is not None else model,
        )

    def compatible_with(self, dim_space: str,
                        protocol_version: str = PROTOCOL_VERSION) -> bool:
        return (self.dim_space == dim_space
                and self.dim_space in KNOWN_DIM_SPACES
                and self.protocol_version == protocol_version)


class Registry:
    """An in-process discovery bus: register(), discover(), deregister()."""

    def __init__(self):
        self._by_id: Dict[int, Capability] = {}

    def register(self, capability: Capability) -> Capability:
        self._by_id[capability.agent_id] = capability
        return capability

    def deregister(self, agent_id: int) -> None:
        self._by_id.pop(agent_id, None)

    def get(self, agent_id: int) -> Optional[Capability]:
        return self._by_id.get(agent_id)

    def all(self) -> List[Capability]:
        return list(self._by_id.values())

    def discover(self, dim_space: str, exclude: Optional[int] = None,
                 protocol_version: str = PROTOCOL_VERSION) -> List[Capability]:
        """Return every registered peer that speaks the given (known) dimension
        space and protocol version. Incompatible peers are filtered out here, so
        they never reach the handshake."""
        return [
            c for c in self._by_id.values()
            if c.agent_id != exclude and c.compatible_with(dim_space, protocol_version)
        ]
