# Connecting a language model to Blanktick

Watch the one-minute walkthrough: [How Claude connects to Blanktick](../ad/blanktick-claude-mcp/renders/video.mp4) (also on [blanktick.org](https://blanktick.org)).

Blanktick can act as an [MCP](https://modelcontextprotocol.io) server, so any model
that speaks MCP — Claude Desktop, Claude Code, Cursor, Windsurf, a local model
behind an MCP-capable client — can ask about this computer's security posture
and get real answers instead of guesses.

```
Blanktick.exe --mcp
```

## What it may change, and who decides

Until 0.2.0 every tool was a question. From 0.2.0 Blanktick can fix what it finds,
and two tools can change the machine: `blanktick_fix_apply` and
`blanktick_fix_undo`. The rules around them are exact:

- **The person decides.** Both refuse, before anything runs, unless the user turned
  on *Let AI assistants apply fixes* in Blanktick > Settings. It is off by default,
  and there is no tool that turns it on.
- **Only Blanktick's fixes.** There is no "run this" tool. A fix is picked by id from
  a fixed catalog of reviewed PowerShell scripts (`Blanktick --fix-scripts` prints
  every one); the arguments only say *which* finding, and the finding's values reach
  the script as quoted literals, never as code.
- **Admin changes need a human click.** A fix that needs administrator rights asks
  Windows for its own UAC prompt. Started from a background MCP connection, Windows
  may show that prompt as a flashing shield in the taskbar; it gives up after about
  two minutes, and declining it changes nothing.
- **Everything is logged and undoable.** Each fix records the value it replaced in
  `%APPDATA%\Blanktick\fixes.jsonl`; `blanktick_fix_log` lists them and
  `blanktick_fix_undo` reverts one. The few fixes whose undo would need a stored
  password say they cannot be undone before they run.
- **A fix is not proof.** The assistant is told to re-scan afterwards and report
  whether the finding is actually gone.

`McpServerTest` pins the two mutating tools: any other tool whose name suggests it
changes something fails the build, and both must say "CHANGES THIS COMPUTER" in
their description.

This matters more here than elsewhere, because Blanktick ships a rule
(`DSK-AI-002`) telling people that an MCP entry lets a model run commands on their
machine. Blanktick's own entry lets a model change settings only from that fixed
list, only with the user's switch on, and only where the user can see and undo it.

## It does not touch the network

MCP has two transports. The HTTP one would make Blanktick a network client and is not
implemented here at any level. This is **stdio**: your client launches Blanktick,
writes JSON-RPC to its standard input, and reads replies from its standard
output. No socket is opened, nothing is bound, nothing is connected to.

The desktop build's bytecode gate still forbids a networking API anywhere in
Blanktick's own classes, and it still passes with this in place.

## Tools

| Tool | What it answers |
|---|---|
| `blanktick_scan` | Full scan: score, every finding with its fix, and the checks that could not be performed. ~100 seconds. |
| `blanktick_facts` | The raw facts read off the machine, **including the nulls**. |
| `blanktick_probe_script` | The exact PowerShell Blanktick runs, so it can be read or re-run by hand. |
| `blanktick_coverage` | What Blanktick can and cannot check here, and why. Does not scan. |
| `blanktick_history` | Past scans from the local store, newest first: when each ran, its score, how many findings. Reads the store, does not scan. |
| `blanktick_search` | Findings across stored scans, filtered by severity / rule / category / date. Reads the store, does not scan. |
| `blanktick_changes` | What is new and what is no longer found between the two most recent scans. Reads the store, does not scan. |
| `blanktick_netlog` | Review a Wireshark capture the user exported (CSV): domains queried, external destinations, cleartext protocols, and any queried name on the offline blocklist. Reads the file, captures nothing. |
| `blanktick_fixes` | The fixes available for the current findings: automatic or guided, needs admin or not, undoable or not, and whether AI fixes are allowed right now. |
| `blanktick_fix_preview` | Exactly what one fix would change for one finding: side effects and the full script, plus its undo. Runs nothing. |
| `blanktick_fix_apply` | **Changes the PC.** Applies one fix to one finding. Refuses unless the user allowed AI fixes in Settings. |
| `blanktick_fix_undo` | **Changes the PC.** Reverts a fix by its log id. Same rule. |
| `blanktick_fix_log` | Every fix applied on this PC, by the user or an assistant, newest first, with undo status. |

The last three let a model **ask about the machine without re-running a
100-second scan** — it searches the stored record instead. They read; they never
scan and never write.

`blanktick_facts` returning `null` for something means *the machine would not answer*,
not *no*. The server says so in its own instructions, because a model
summarising a scan is exactly the situation where "not checkable" gets rounded
to "fine".

## The searchable history is off by default

`blanktick_history`, `blanktick_search` and `blanktick_changes` read a local
store of past scans. **It is empty until you turn it on**, because keeping a
record of how insecure a machine was is exactly what decision D-05 said not to
do — a file listing a machine's weaknesses is a map for whoever reads it next,
and *"the app never touches the network"* does not change that: a local file is
a local file.

So enabling it is your explicit choice. In `%APPDATA%\Blanktick\settings.conf`:

```
keepHistory=true
```

Then each completed scan appends one line to `%APPDATA%\Blanktick\history.jsonl`.
Two things keep it faithful to the reason D-05 existed:

- **Summary, not snapshot.** Only rule *outcomes* are stored — id, severity,
  category, the on-screen title, points. The specifics that would make it a
  target map (the actual DNS address, account names, open ports, full paths)
  live elsewhere and never reach this file. A test asserts the omission.
- **Every answer is dated.** A stored result is not a live reading, and the
  tools say so and print the age, so a model cannot read a day-old snapshot and
  report "you're fine".

Delete `history.jsonl` at any time, or set `keepHistory=false`, and recording
stops.

## Setup

### The easy way: install it as a Claude extension or plugin

**Claude Desktop — one click.** Download [`Blanktick-0.2.1.mcpb`](https://dl.blanktick.org/Blanktick-0.2.1.mcpb) and double-click it, or
drag it onto *Settings → Extensions*. The bundle carries Blanktick itself, so there is
no config file to edit and nothing else to install. Build it with
`tools/build-mcpb.sh`; the manifest is `integrations/claude-desktop/manifest.json`.

**Claude Code — a plugin.** This repository is also a plugin marketplace:

```
/plugin marketplace add opemaid/blanktick
/plugin install blanktick@blanktick
```

The plugin (`plugins/blanktick/`) adds the MCP server, a `security-checkup` skill
that carries the two reporting rules below into every answer, and a
`/blanktick:checkup` command. It does not bundle Blanktick: install the app first.
Its launcher looks in `%LOCALAPPDATA%\Blanktick`, `%LOCALAPPDATA%\Programs\Blanktick`
and `%ProgramFiles%\Blanktick`; for the portable zip or a source build, set
`BLANKTICK_EXE` to the full path of `Blanktick.exe`.

### Microsoft Store install: no path needed

The Store package (0.1.4 and later) does two things on install:

- **`blanktick.exe` alias.** Use `blanktick.exe` as the command in any MCP client
  instead of the full path, which for a Store app sits under the hidden
  `WindowsApps` folder. GitHub Copilot in VS Code (`.vscode/mcp.json`, Agent mode):

  ```json
  { "servers": { "blanktick": { "type": "stdio", "command": "blanktick.exe", "args": ["--mcp"] } } }
  ```

- **Windows agent registry.** The package declares the
  `com.microsoft.windows.ai.mcpServer` extension, so Blanktick's server is listed
  in the Windows On-Device Agent Registry for agents that read it. The Microsoft
  Copilot app does **not** use third-party servers from it yet (as of Copilot
  156, it only uses Microsoft's own Settings and Files connectors). The
  registration is there so Blanktick works on the day that changes. The
  registration file, `desktop/msix/mcp/manifest.json`, is generated by
  `tools/gen-msix-mcp-manifest.py` from the server's own `initialize` and
  `tools/list` replies, so it cannot describe tools the server does not have.

### By hand

Claude Desktop — `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "blanktick": {
      "command": "C:\\Program Files\\Blanktick\\Blanktick.exe",
      "args": ["--mcp"]
    }
  }
}
```

Claude Code:

```
claude mcp add blanktick -- "C:\Program Files\Blanktick\Blanktick.exe" --mcp
```

Cursor / Windsurf use the same `mcpServers` shape in their own config files.

Running from a source checkout instead of an installed build:

```
gradlew :desktop:run --args="--mcp" --console=plain -q
```

That works, but Gradle prints to stdout in some configurations and **stdout is
the protocol** — a single stray line corrupts the stream and the client
disconnects with a parse error that names nothing useful. Prefer the packaged
executable for anything but debugging.

## A note on what the model will tell you

The score is deductions subtracted from 100, so it is only meaningful next to
the coverage. A machine where most checks could not run scores *high*, because
nothing was found to deduct for. The scan output states this every time, and the
server's instructions tell the model to carry it through — but it is worth
knowing when you read a cheerful summary.
