#!/usr/bin/env python3
"""Writes desktop/msix/mcp/manifest.json: the registration that lists Blanktick's
MCP server with the Windows On-Device Agent Registry (ODR) when the MSIX is installed.

Built from the .mcpb manifest plus the server's REAL initialize and tools/list
replies (captured from a packaged Blanktick.exe --mcp), so the static responses
Windows shows agents before launching the server cannot drift from what it says.

Usage: python tools/gen-msix-mcp-manifest.py <path to Blanktick.exe>
"""
import json, subprocess, sys, pathlib

root = pathlib.Path(__file__).resolve().parent.parent
exe = str(pathlib.Path(sys.argv[1]).resolve())
reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize",
     "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "gen-msix-mcp-manifest", "version": "0"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
]
out = subprocess.run([exe, "--mcp"], input="\n".join(json.dumps(r) for r in reqs) + "\n",
                     capture_output=True, text=True, timeout=120, encoding="utf-8").stdout
replies = {m["id"]: m for m in (json.loads(l) for l in out.splitlines() if l.strip()) if "id" in m}
init, tools = replies[1]["result"], replies[2]["result"]
if not tools.get("tools"):
    sys.exit("tools/list returned no tools; refusing to write an empty registration")

mcpb = json.loads((root / "integrations/claude-desktop/manifest.json").read_text(encoding="utf-8"))
reg = {
    "manifest_version": "0.3",
    "name": mcpb["name"],
    "display_name": mcpb["display_name"],
    "version": mcpb["version"],
    "description": "Ask your AI assistant how secure this PC is, get answers read off the machine, and fix what it finds with your permission. Offline.",
    "long_description": mcpb["long_description"].replace("Claude recommends", "your assistant recommends"),
    "author": mcpb["author"],
    "homepage": mcpb["homepage"],
    "documentation": mcpb["documentation"],
    "repository": mcpb["repository"],
    "support": "https://github.com/opemaid/blanktick/issues",
    "server": {
        "type": "binary",
        "entry_point": "Blanktick.exe",
        # blanktick.exe is the package's app execution alias (see AppxManifest.xml)
        "mcp_config": {"command": "blanktick.exe", "args": ["--mcp"]},
    },
    "tools": [{k: t[k] for k in ("name", "description", "inputSchema") if k in t} for t in tools["tools"]],
    "tools_generated": False,
    "keywords": mcpb["keywords"],
    "license": mcpb["license"],
    "compatibility": mcpb["compatibility"],
    "_meta": {"com.microsoft.windows": {"static_responses": {"initialize": init, "tools/list": tools}}},
}
dst = root / "desktop/msix/mcp/manifest.json"
dst.write_text(json.dumps(reg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"wrote {dst} with {len(reg['tools'])} tools")
