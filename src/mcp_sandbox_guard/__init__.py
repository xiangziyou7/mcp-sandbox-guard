"""Offline tool-call policy and execution guards."""

from ._core import Decision, GuardModel, Severity, canonical_json, sha256_canonical
from .delegation import (
    DelegationChain,
    DelegationError,
    DelegationScope,
    DelegationToken,
    DelegationVerificationReport,
    firewall_for_delegation,
    verify_delegation_chain,
)
from .fuzzer import FuzzFailure, FuzzReport, run_security_fuzz
from .mcp_middleware import (
    ApprovalCallback,
    Handler,
    MCPJsonRpcGuard,
    RpcAuditRecord,
    RpcResponse,
    guard_ndjson_stream,
)
from .otlp_audit import export_otlp_audit_bundle, receipt_to_otlp_span
from .policy_firewall import (
    FirewallPolicy,
    MCPPolicyFirewall,
    PolicyDecisionReceipt,
    ToolCallRequest,
    ToolPolicyRule,
)
from .policy_loader import (
    PolicyChange,
    PolicyDiff,
    PolicyEscalationError,
    diff_policies,
    load_policy,
)
from .redactor import (
    FailClosedRedactor,
    RedactionContractError,
    RedactionPolicy,
    assert_redacted,
    find_secret_markers,
)
from .sandbox_runner import SandboxConfig, SandboxExecutionResult, SandboxRunner
from .sarif import (
    Sarif,
    render_sarif_json,
    to_sarif_from_benchmark,
    to_sarif_from_receipt,
    to_sarif_from_shell,
)
from .schemas import export_artifact_schemas, write_schema_bundle
from .shell_analyzer import (
    InlineScript,
    ShellAnalyzer,
    ShellRule,
    ShellScanReport,
    extract_inline_scripts,
    normalize_posix_continuations,
)
from .stream_redactor import StreamingRedactor

__version__ = "1.0.0"

__all__ = [
    "ApprovalCallback",
    "Decision",
    "DelegationChain",
    "DelegationError",
    "DelegationScope",
    "DelegationToken",
    "DelegationVerificationReport",
    "FailClosedRedactor",
    "FirewallPolicy",
    "FuzzFailure",
    "FuzzReport",
    "GuardModel",
    "Handler",
    "InlineScript",
    "MCPJsonRpcGuard",
    "MCPPolicyFirewall",
    "PolicyChange",
    "PolicyDecisionReceipt",
    "PolicyDiff",
    "PolicyEscalationError",
    "RedactionContractError",
    "RedactionPolicy",
    "RpcAuditRecord",
    "RpcResponse",
    "SandboxConfig",
    "SandboxExecutionResult",
    "SandboxRunner",
    "Sarif",
    "Severity",
    "ShellAnalyzer",
    "ShellRule",
    "ShellScanReport",
    "StreamingRedactor",
    "ToolCallRequest",
    "ToolPolicyRule",
    "assert_redacted",
    "canonical_json",
    "diff_policies",
    "export_artifact_schemas",
    "export_otlp_audit_bundle",
    "extract_inline_scripts",
    "find_secret_markers",
    "firewall_for_delegation",
    "guard_ndjson_stream",
    "load_policy",
    "normalize_posix_continuations",
    "receipt_to_otlp_span",
    "render_sarif_json",
    "run_security_fuzz",
    "sha256_canonical",
    "to_sarif_from_benchmark",
    "to_sarif_from_receipt",
    "to_sarif_from_shell",
    "verify_delegation_chain",
    "write_schema_bundle",
]
