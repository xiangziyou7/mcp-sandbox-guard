"""Offline, root-relative capability delegation. Hashes bind content and order."""

from pydantic import Field

from ._core import GuardModel, sha256_canonical
from .policy_firewall import FirewallPolicy, MCPPolicyFirewall
from .policy_loader import PolicyEscalationError, diff_policies


class DelegationError(ValueError):
    """A delegation path violates its structural or integrity contract."""


class DelegationScope(GuardModel):
    parent_agent: str = Field(min_length=1)
    child_agent: str = Field(min_length=1)
    policy: FirewallPolicy


class DelegationToken(GuardModel):
    scope: DelegationScope
    depth: int = Field(ge=1, strict=True)
    parent_token_sha256: str
    policy_sha256: str
    token_sha256: str


class DelegationChain(GuardModel):
    root_agent: str = Field(min_length=1)
    tokens: tuple[DelegationToken, ...] = ()

    def delegate(
        self, root_policy: FirewallPolicy, child_agent: str, policy: FirewallPolicy
    ) -> "DelegationChain":
        """Verify the existing prefix before appending a freshly minted token."""
        parent = root_policy
        parent_agent = self.root_agent
        parent_hash = sha256_canonical(root_policy)
        if self.tokens:
            _verify(self, root_policy)
            previous = self.tokens[-1]
            parent, parent_agent = previous.scope.policy, previous.scope.child_agent
            parent_hash = previous.token_sha256
        scope = DelegationScope(parent_agent=parent_agent, child_agent=child_agent, policy=policy)
        depth = len(self.tokens) + 1
        _attenuate(parent, policy, depth)
        if child_agent == self.root_agent or any(
            t.scope.child_agent == child_agent for t in self.tokens
        ):
            raise DelegationError("agent-cycle")
        policy_hash = sha256_canonical(policy)
        token = DelegationToken(
            scope=scope,
            depth=depth,
            parent_token_sha256=parent_hash,
            policy_sha256=policy_hash,
            token_sha256=_digest(scope, depth, parent_hash, policy_hash),
        )
        return DelegationChain(root_agent=self.root_agent, tokens=(*self.tokens, token))


class DelegationVerificationReport(GuardModel):
    valid: bool
    depth: int
    root_policy_sha256: str
    policy_sha256: str
    chain_sha256: str
    violations: tuple[str, ...]


def _digest(scope: DelegationScope, depth: int, parent_hash: str, policy_hash: str) -> str:
    return sha256_canonical(
        {
            "scope": scope.model_dump(mode="json"),
            "depth": depth,
            "parent_token_sha256": parent_hash,
            "policy_sha256": policy_hash,
        }
    )


def _attenuate(parent: FirewallPolicy, child: FirewallPolicy, depth: int) -> None:
    diff = diff_policies(parent, child)
    if diff.is_escalation:
        raise PolicyEscalationError(diff)
    # The parent's cap controls issuing this hop. A leaf may set zero to stop issuance.
    if depth > parent.max_delegation_depth:
        raise DelegationError("delegation-depth")


def _verify(chain: DelegationChain, root_policy: FirewallPolicy) -> None:
    if not chain.tokens:
        raise DelegationError("empty-chain")
    parent, agent = root_policy, chain.root_agent
    previous = sha256_canonical(parent)
    seen = {agent}
    for depth, token in enumerate(chain.tokens, 1):
        scope = token.scope
        if token.depth != depth or scope.parent_agent != agent:
            raise DelegationError("disconnected-hop")
        if scope.child_agent in seen:
            raise DelegationError("agent-cycle")
        policy_hash = sha256_canonical(scope.policy)
        if previous != token.parent_token_sha256 or policy_hash != token.policy_sha256:
            raise DelegationError("digest-mismatch")
        if token.token_sha256 != _digest(scope, depth, previous, policy_hash):
            raise DelegationError("token-digest")
        _attenuate(parent, scope.policy, depth)
        parent, agent, previous = scope.policy, scope.child_agent, token.token_sha256
        seen.add(agent)


def verify_delegation_chain(
    chain: DelegationChain, root_policy: FirewallPolicy
) -> DelegationVerificationReport:
    violations: tuple[str, ...] = ()
    try:
        _verify(chain, root_policy)
    except DelegationError as exc:
        violations = (str(exc),)
    except PolicyEscalationError:
        violations = ("policy-escalation",)
    except (ValueError, OSError, RuntimeError):
        violations = ("invalid-policy-boundary",)
    return DelegationVerificationReport(
        valid=not violations,
        depth=len(chain.tokens),
        root_policy_sha256=sha256_canonical(root_policy),
        policy_sha256=sha256_canonical(
            chain.tokens[-1].scope.policy if chain.tokens else root_policy
        ),
        chain_sha256=sha256_canonical(chain),
        violations=violations,
    )


def firewall_for_delegation(
    chain: DelegationChain, root_policy: FirewallPolicy
) -> MCPPolicyFirewall:
    _verify(chain, root_policy)
    return MCPPolicyFirewall(chain.tokens[-1].scope.policy)
