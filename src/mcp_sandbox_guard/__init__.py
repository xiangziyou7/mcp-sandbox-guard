"""Offline tool-call policy and execution guards."""

from ._core import Decision, GuardModel, Severity, canonical_json, sha256_canonical
from .fuzzer import FuzzFailure, FuzzReport, run_security_fuzz
from .mcp_middleware import (
    ApprovalCallback,
    Handler,
    MCPJsonRpcGuard,
    RpcAuditRecord,
    RpcResponse,
    guard_ndjson_stream,
)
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
from .shell_analyzer import (
    InlineScript,
    ShellAnalyzer,
    ShellRule,
    ShellScanReport,
    extract_inline_scripts,
    normalize_posix_continuations,
)

__version__ = "0.2.0"

__all__ = [
    "ApprovalCallback",
    "Decision",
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
    "ToolCallRequest",
    "ToolPolicyRule",
    "assert_redacted",
    "canonical_json",
    "diff_policies",
    "extract_inline_scripts",
    "find_secret_markers",
    "guard_ndjson_stream",
    "load_policy",
    "normalize_posix_continuations",
    "render_sarif_json",
    "run_security_fuzz",
    "sha256_canonical",
    "to_sarif_from_benchmark",
    "to_sarif_from_receipt",
    "to_sarif_from_shell",
]
