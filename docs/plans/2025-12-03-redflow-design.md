# RedFlow: AI-Orchestrated Pentesting Operator

**Date:** 2025-12-03
**Status:** Approved
**Goal:** Prove technical feasibility of full Recon→Exploit chain

---

## 1. Overview

RedFlow is an AI-augmented automated penetration testing framework. It uses LangGraph for orchestration, MCP for tool integration, and Claude for decision-making. Human operators maintain control via mandatory approval gates.

### Target Environment
- Local vulnerable VM (DVWA/Metasploitable)
- Deterministic attack surface for validation

### Success Criteria
```
✓ Input target IP → AI runs recon → Human approves
✓ AI scans for vulns → finds SQLi → Human approves exploitation
✓ AI exploits → extracts data → Report generated
✓ All steps visible in LangSmith Studio
```

---

## 2. Technical Stack

| Component | Choice | Rationale |
|-----------|--------|-----------|
| Orchestrator | LangGraph | Graph-based flow, state checkpoints, conditional branching |
| Observability | LangSmith Studio | Visual debugging, rewind/replay, prompt playground |
| LLM | Claude (Anthropic API) | Best reasoning for security context |
| Tool Protocol | MCP (hybrid) | Existing servers for security tools + native tools for custom logic |
| State Store | PostgreSQL | Engagement state, findings, scan history |

---

## 3. Architecture

### 3.1 Core Orchestration

```
┌─────────────────────────────────────────────────────────────────┐
│                        LangGraph Graph                          │
│                                                                 │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐  │
│  │  Target  │───▶│  Recon   │───▶│  Vuln    │───▶│  Exploit │  │
│  │  Input   │    │  Node    │    │  Node    │    │  Node    │  │
│  └──────────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘  │
│                       │               │               │         │
│                       ▼               ▼               ▼         │
│                  ┌─────────┐    ┌─────────┐    ┌─────────┐     │
│                  │ Human   │    │ Human   │    │ Post-   │     │
│                  │ Gate 1  │    │ Gate 2  │    │ Exploit │     │
│                  └─────────┘    └─────────┘    └─────────┘     │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │   MCP Client    │
                    │  (Tool Router)  │
                    └────────┬────────┘
                             │
        ┌────────────────────┼────────────────────┐
        ▼                    ▼                    ▼
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│  MCP Server  │    │  MCP Server  │    │  MCP Server  │
│    (nmap)    │    │   (nuclei)   │    │  (sqlmap)    │
└──────────────┘    └──────────────┘    └──────────────┘
```

### 3.2 Hybrid Tool Architecture

**Existing MCP Servers (don't reinvent):**
- `@cyproxio/mcp-for-security` — nmap, nuclei, sqlmap, ffuf, masscan
- `@mark3labs/nuclei-mcp` — dedicated nuclei server
- `@phialsbasement/nmap-scanner` — dedicated nmap server

**Native @tools (custom logic):**
- `validate_scope()` — reject out-of-scope targets
- `parse_findings()` — structure raw tool output
- `check_human_gate()` — interrupt for approval
- `store_state()` — persist to PostgreSQL
- `generate_report()` — markdown output

**Setup Pattern:**
```python
from langchain_mcp_adapters import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent

async with MultiServerMCPClient({
    "security-tools": {
        "command": "npx",
        "args": ["-y", "@cyproxio/mcp-for-security"]
    }
}) as mcp_client:

    mcp_tools = mcp_client.get_tools()
    all_tools = mcp_tools + [validate_scope, parse_findings, check_human_gate]

    agent = create_react_agent(
        model=ChatAnthropic(model="claude-sonnet-4-20250514"),
        tools=all_tools,
        checkpointer=PostgresSaver(db)
    )
```

### 3.3 State Management

**Database Schema:**
```
engagements          findings              scan_history
─────────────────    ─────────────────     ─────────────────
id                   id                    id
target               engagement_id         engagement_id
scope (JSONB)        phase                 tool
phase                type (port/vuln/cred) target
status               severity              timestamp
created_at           raw_output            status
                     parsed_data (JSONB)
```

**State TypedDict:**
```python
class PentestState(TypedDict):
    target: str                    # IP, domain, or CIDR
    scope: list[str]               # Allowed targets
    phase: str                     # Current phase
    findings: list[Finding]        # Aggregated results
    credentials: list[Credential]  # Harvested creds
    human_approved: bool           # Gate status
    scan_history: set[str]         # Prevent re-scanning
```

### 3.4 Human Gates

```python
from langgraph.types import interrupt

def human_gate_node(state: PentestState) -> PentestState:
    summary = {
        "phase": state["phase"],
        "findings_count": len(state["findings"]),
        "high_severity": [f for f in state["findings"] if f["severity"] == "high"],
        "next_action": state["proposed_next_action"],
    }

    human_decision = interrupt(summary)

    if human_decision["approved"]:
        return {**state, "human_approved": True}
    else:
        return {**state, "human_approved": False, "phase": "aborted"}
```

**Safety Features:**
| Feature | Implementation |
|---------|----------------|
| Scope enforcement | Every tool call validates target against scope |
| Scan deduplication | `scan_history` prevents redundant scans |
| Kill switch | Set `status = 'aborted'` → all nodes check before executing |
| Audit log | Every tool invocation logged with timestamp, input, output |

### 3.5 Observability (LangSmith Studio)

**Setup:**
```python
import os
os.environ["LANGCHAIN_TRACING_V2"] = "true"
os.environ["LANGCHAIN_API_KEY"] = "ls_..."
os.environ["LANGCHAIN_PROJECT"] = "redflow-pentest"
```

**Capabilities:**
- Graph visualization — see exact flow, which node fired
- State inspection — click any node to see full state
- Rewind & replay — failed at exploit? rewind to vuln_scan, tweak, re-run
- LLM call details — prompt, response, tokens, latency
- Tool call traces — nmap input/output, timing
- Prompt playground — edit any LLM call, test variations

---

## 4. Project Structure

```
redflow/
├── pyproject.toml
├── .env.example
│
├── src/
│   ├── graph/
│   │   ├── state.py            # PentestState TypedDict
│   │   ├── nodes/
│   │   │   ├── recon.py        # Phase 2
│   │   │   ├── vuln_scan.py    # Phase 3
│   │   │   ├── exploit.py      # Phase 4
│   │   │   ├── post_exploit.py # Phase 5
│   │   │   └── human_gate.py   # Approval interrupt
│   │   └── builder.py          # Compiles full graph
│   │
│   ├── tools/
│   │   ├── mcp_client.py       # MCP server connections
│   │   ├── native/
│   │   │   ├── scope.py        # validate_scope()
│   │   │   ├── parsers.py      # parse_nmap(), parse_nuclei()
│   │   │   └── reporting.py    # generate_report()
│   │   └── registry.py         # Combines MCP + native tools
│   │
│   ├── db/
│   │   ├── models.py           # SQLAlchemy models
│   │   ├── migrations/
│   │   └── checkpointer.py     # PostgresSaver setup
│   │
│   └── api/
│       └── cli.py              # CLI for target input + approvals
│
├── tests/
│   ├── test_scope_validation.py
│   ├── test_parsers.py
│   └── test_graph_flow.py
│
└── lab/
    ├── docker-compose.yml      # DVWA + PostgreSQL
    └── targets.yml             # Known vulns for validation
```

**Dependencies:**
```toml
[project]
dependencies = [
    "langgraph>=0.2.0",
    "langchain-anthropic>=0.2.0",
    "langchain-mcp-adapters>=0.1.0",
    "langsmith>=0.1.0",
    "psycopg[binary]>=3.1.0",
    "sqlalchemy>=2.0.0",
    "alembic>=1.13.0",
    "typer>=0.12.0",
    "pydantic>=2.0.0",
]
```

---

## 5. Implementation Phases

### Phase 1: Foundation
**Validation:** Graph runs in LangSmith Studio

| Task | Output |
|------|--------|
| Project setup | `pyproject.toml`, `.env`, basic structure |
| PostgreSQL + DVWA | `docker-compose.yml` running locally |
| Empty LangGraph | Graph with placeholder nodes, visible in Studio |
| MCP connection | `@cyproxio/mcp-for-security` connected |

### Phase 2: Recon Loop
**Validation:** Finds open ports on DVWA

| Task | Output |
|------|--------|
| Recon node | Calls nmap, parses output to `Finding` objects |
| State persistence | Findings stored in PostgreSQL |
| Human Gate 1 | Graph pauses, shows summary, resumes on approval |
| Scope validation | Out-of-scope targets rejected |

### Phase 3: Vuln + Exploit
**Validation:** Finds and exploits SQLi in DVWA

| Task | Output |
|------|--------|
| Vuln scan node | Nuclei scans targets from recon, finds SQLi |
| Exploit node | SQLMap confirms injection, extracts data |
| Human Gate 2 | Review vulns before exploitation |
| Callback validation | (Optional) interactsh for OOB vulns |

### Phase 4-5: Post-Exploit
**Validation:** Full chain works

| Task | Output |
|------|--------|
| Post-exploit enum | LinPEAS-style enumeration after access |
| Credential harvesting | Finds DB creds in DVWA config |
| Report generation | Markdown report with full attack chain |
| Code analysis loop | (If codebase found) Semgrep re-triggered |

---

## 6. Tool Mapping by Phase

| Phase | MCP Tools | Native Tools |
|-------|-----------|--------------|
| 1: Init | — | `validate_scope`, `store_target` |
| 2: Recon | `nmap_scan`, `whois_lookup`, `subfinder` | `parse_findings`, `aggregate_results` |
| 3: Vuln Scan | `nuclei_scan`, `nikto_scan` | `check_human_gate`, `prioritize_vulns` |
| 4: Exploit | `sqlmap_scan`, custom scripts | `validate_callback`, `store_credentials` |
| 5: Report | — | `generate_report`, `export_findings` |

---

## 7. Risks & Mitigations

| Risk | Mitigation |
|------|------------|
| AI hallucinates vulnerability | Tools return binary success/fail; human gate required |
| Scope creep (attacks third-party) | Allow-list filter on every tool call |
| Infinite scanning loop | `scan_history` tracks scanned assets |
| Tool execution fails | Retry logic + fallback to manual |

---

## 8. References

- [LangGraph Documentation](https://python.langchain.com/docs/langgraph)
- [LangSmith Studio](https://docs.langchain.com/langsmith/studio)
- [langchain-mcp-adapters](https://github.com/langchain-ai/langchain-mcp-adapters)
- [MCP for Security](https://github.com/cyproxio/mcp-for-security)
- [Strix (similar project)](https://www.helpnetsecurity.com/2025/11/17/strix-open-source-ai-agents-penetration-testing/)
