"""Authorize the example request, read its file, and scrub the JSON response."""

import json
from pathlib import Path

from mcp_sandbox_guard import Decision, FirewallPolicy, MCPPolicyFirewall, ToolCallRequest

samples = Path("examples")
firewall = MCPPolicyFirewall(
    FirewallPolicy.model_validate_json((samples / "policy.json").read_bytes())
)
request = ToolCallRequest.model_validate_json((samples / "request.json").read_bytes())
receipt = firewall.check_call(request)
if receipt.decision != Decision.ALLOW:
    raise SystemExit(receipt.decision.value)
path = request.arguments["path"]
assert isinstance(path, str)
print(json.dumps(firewall.inspect_output(json.loads((samples / path).read_bytes())), indent=2))
