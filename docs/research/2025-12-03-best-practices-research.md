# Best Practices Research: AI-Orchestrated Pentesting Framework

**Date:** 2025-12-03
**Purpose:** Validate and improve implementation plan based on official documentation and industry patterns

---

## 1. LangGraph Best Practices

### Sources
- [LangGraph Official Docs](https://www.langchain.com/langgraph)
- [Advanced Multi-Agent Guide 2025](https://medium.com/@kacperwlodarczyk/advanced-multi-agent-development-with-langgraph-expert-guide-best-practices-2025-4067b9cec634)
- [Building LangGraph Blog](https://blog.langchain.com/building-langgraph/)

### Key Patterns

**1. Six Production Features:**
- Parallelization
- Streaming
- Checkpointing
- Human-in-the-loop
- Tracing
- Task queue

**2. Control Flow Patterns:**
| Pattern | Use Case |
|---------|----------|
| Sequential (Pipeline) | Simple workflows, deterministic order |
| Parallel (Scatter-Gather) | Independent tasks, speed optimization |
| Hub-and-Spoke | Central coordinator dispatching to specialists |
| Hierarchical (Subgraphs) | Modular, reusable agent groups |

**3. State Management:**
- Reducers determine how updates are applied
- Explicit state management with shared context
- Dynamic decision-making at runtime
- Modularity: nodes can be developed/tested independently

**4. ReAct Pattern:**
- Best for tool use and complex planning
- Use `create_react_agent` for standard pattern
- Weaves actions dynamically based on reasoning

### Recommendations for RedFlow:
- Use **Hub-and-Spoke** pattern (central orchestrator → specialized phase nodes)
- Implement **subgraphs** for reusable components (e.g., "recon subgraph")
- Start simple, add complexity incrementally

---

## 2. LangSmith Studio Setup

### Sources
- [Tracing Quickstart](https://docs.langchain.com/langsmith/observability-quickstart)
- [LangGraph Studio Setup Guide](https://ojitha.github.io/ai/langchain/langgraph/2025/09/05/LangGraph_studio_v2.html)

### Required Configuration

```python
# .env file
LANGCHAIN_TRACING_V2=true
LANGCHAIN_PROJECT=redflow-pentest
LANGCHAIN_API_KEY=ls_...
```

### langgraph.json (Required for Studio)

```json
{
  "dependencies": ["./"],
  "graphs": {
    "pentest": "./src/graph/builder.py:build_graph"
  },
  "env": ".env"
}
```

### Key Capabilities:
- Graph mode: detailed technical debugging
- Chat mode: simpler business-user testing
- Traces capture: LLM calls, tool calls, state at each node
- `@traceable` decorator for custom spans

---

## 3. langchain-mcp-adapters (CRITICAL UPDATES)

### Sources
- [GitHub Repository](https://github.com/langchain-ai/langchain-mcp-adapters)
- [LangChain MCP Docs](https://docs.langchain.com/oss/python/langchain/mcp)

### IMPORTANT: v0.1.0+ Breaking Change

**OLD (No longer works):**
```python
# ❌ DEPRECATED - async context manager removed in v0.1.0
async with MultiServerMCPClient({...}) as client:
    tools = client.get_tools()
```

**NEW (Correct pattern):**
```python
# ✅ CORRECT - Stateless by default
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient({
    "security-tools": {
        "command": "npx",
        "args": ["-y", "@cyproxio/mcp-for-security"],
        "transport": "stdio",
    }
})

# Get tools (creates fresh session per invocation)
tools = await client.get_tools()
```

### Transport Types:
| Transport | Use Case |
|-----------|----------|
| `stdio` | Local tools, subprocess communication |
| `streamable_http` | Remote servers, multiple clients |
| `sse` | Server-sent events |

### Session Management (if needed):
```python
from langchain_mcp_adapters.tools import load_mcp_tools

async with client.session("security-tools") as session:
    tools = await load_mcp_tools(session)
```

---

## 4. @cyproxio/mcp-for-security

### Sources
- [GitHub Repository](https://github.com/cyproxio/mcp-for-security)
- [PulseMCP Listing](https://www.pulsemcp.com/servers/cyproxio-security-tools)

### Available Tools (23 total)

| Category | Tools |
|----------|-------|
| **Recon** | Amass, Alterx, Assetfinder, Cero, crt.sh, shuffledns |
| **Web Security** | FFUF, Arjun, Katana, httpx, Waybackurls |
| **Network** | Nmap, Masscan, SSLScan |
| **Vuln Assessment** | Nuclei, SQLmap, WPScan, Smuggler |
| **Specialized** | Gowitness, MobSF, Scout Suite |

### Installation Methods:

**Docker (Recommended):**
```bash
docker pull cyprox/mcp-for-security
```

**Claude Code Integration:**
```bash
claude mcp add-json "security-tools-bridge" '{"command":"npx","args":["-y","@cyproxio/mcp-for-security"]}'
```

**npx Direct:**
```bash
npx -y @cyproxio/mcp-for-security
```

---

## 5. PostgresSaver (CRITICAL FIXES)

### Sources
- [PyPI Package](https://pypi.org/project/langgraph-checkpoint-postgres/)
- [Medium Tutorial](https://medium.com/@sajith_k/using-postgresql-with-langgraph-for-state-management-and-vector-storage-df4ca9d9b89e)

### CRITICAL: Required Connection Parameters

```python
# ❌ WRONG - Will cause TypeError
conn = Connection.connect(db_uri)

# ✅ CORRECT - Must include these parameters
from psycopg.rows import dict_row

conn = Connection.connect(
    db_uri,
    autocommit=True,        # Required for .setup() to commit tables
    row_factory=dict_row,   # Required for dictionary-style row access
)
```

### Complete Setup Pattern:

```python
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg import Connection
from psycopg.rows import dict_row

DB_URI = "postgresql://redflow:redflow@localhost:5432/redflow?sslmode=disable"

# Option 1: Using from_conn_string (recommended)
with PostgresSaver.from_conn_string(DB_URI) as checkpointer:
    checkpointer.setup()  # Creates tables on first run
    graph = builder.compile(checkpointer=checkpointer)

# Option 2: Manual connection (if you need pool)
conn = Connection.connect(
    DB_URI,
    autocommit=True,
    row_factory=dict_row,
)
checkpointer = PostgresSaver(conn)
checkpointer.setup()
```

### Async Version:
```python
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

async with AsyncPostgresSaver.from_conn_string(DB_URI) as checkpointer:
    await checkpointer.setup()
```

---

## 6. LangGraph interrupt() Pattern

### Sources
- [LangChain Blog - Interrupt Announcement](https://blog.langchain.com/making-it-easier-to-build-human-in-the-loop-agents-with-interrupt/)
- [Human-in-the-Loop Docs](https://langchain-ai.github.io/langgraphjs/concepts/human_in_the_loop/)

### How interrupt() Works:

1. **Pause:** `interrupt(data)` pauses graph, saves state to checkpointer
2. **Mark:** Thread marked as `interrupted`
3. **Store:** Data passed to `interrupt` stored in persistence layer
4. **Resume:** Use `Command(resume=response)` to continue

### Complete Pattern:

```python
from langgraph.types import interrupt, Command
from typing import Literal

def human_approval_node(state: dict) -> Command[Literal["proceed", "abort"]]:
    """Pause for human approval."""

    # This pauses execution and returns control
    is_approved = interrupt({
        "question": "Approve exploitation of this vulnerability?",
        "findings": state["findings"],
        "proposed_action": state["next_action"],
    })

    # When resumed, is_approved contains human's response
    if is_approved:
        return Command(goto="proceed")
    else:
        return Command(goto="abort")
```

### Resuming the Graph:

```python
from langgraph.types import Command

# Check thread status
thread_state = graph.get_state(config)
if thread_state.next == ("human_approval_node",):
    # Thread is waiting at interrupt

    # Resume with human decision
    result = graph.invoke(
        Command(resume=True),  # or resume=False to reject
        config
    )
```

### Key Behaviors:
- Re-runs work in current node before interrupt (not previous nodes)
- Minimal resource consumption while waiting
- Can resume on different machines (state in DB)

---

## 7. Existing Framework Patterns

### Strix Architecture

**Source:** [GitHub - usestrix/strix](https://github.com/usestrix/strix)

| Component | Implementation |
|-----------|----------------|
| **Orchestration** | Graph-based multi-agent |
| **LLM Abstraction** | LiteLLM (provider-agnostic) |
| **Browser Automation** | Playwright |
| **HTTP Proxy** | Caido |
| **Recon Tools** | ProjectDiscovery suite |
| **UI** | Textual (terminal UI) |
| **Sandboxing** | Docker containers |

**Key Pattern: Think-Plan-Act-Observe Loop**
- Implements ReAct paradigm
- Manager agent breaks down objectives
- Worker agents execute specific tasks
- Dynamic strategy adjustment based on findings

### PentAGI Architecture

**Source:** [GitHub - vxcontrol/pentagi](https://github.com/vxcontrol/pentagi)

| Component | Implementation |
|-----------|----------------|
| **Backend** | Go |
| **Frontend** | React |
| **API** | REST + GraphQL |
| **Database** | PostgreSQL (with vector store) |
| **Tools** | 20+ security tools |
| **Monitoring** | OpenTelemetry, Grafana, Jaeger |

**Key Features:**
- Multi-agent system with smart memory
- Long-term storage of successful approaches
- Microservices architecture
- Horizontal scaling support

---

## 8. DVWA Setup

### Sources
- [StationX DVWA Guide 2025](https://www.stationx.net/dvwa-damn-vulnerable-web-application/)
- [Pentest Lab Setup](https://www.hackingarticles.in/web-application-pentest-lab-setup-using-docker/)

### Docker Command:
```bash
docker run --rm -it -p 8080:80 vulnerables/web-dvwa
```

### Setup Steps:
1. Navigate to http://localhost:8080
2. Login: `admin` / `password`
3. Click "Create / Reset Database"
4. Set Security Level to "Low" for testing

### Known Vulnerabilities (Low Security):
| Vulnerability | Location |
|---------------|----------|
| SQL Injection | User ID lookup, Login |
| Command Injection | Ping form |
| File Upload | Upload form (arbitrary PHP) |
| XSS (Reflected) | Name input |
| XSS (Stored) | Guestbook |
| CSRF | Password change |
| LFI/RFI | File inclusion |

### SQLMap Testing:
```bash
sqlmap -u "http://localhost:8080/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --cookie="PHPSESSID=xxx; security=low" \
  --dbs
```

---

## 9. Critical Corrections to Implementation Plan

### FIX 1: MultiServerMCPClient Usage

**Before (Incorrect):**
```python
async with MultiServerMCPClient({...}) as mcp_client:
    mcp_tools = mcp_client.get_tools()
```

**After (Correct):**
```python
client = MultiServerMCPClient({
    "security-tools": {
        "command": "npx",
        "args": ["-y", "@cyproxio/mcp-for-security"],
        "transport": "stdio",
    }
})
tools = await client.get_tools()
```

### FIX 2: PostgresSaver Connection

**Before (Incorrect):**
```python
checkpointer = PostgresSaver(conn)
```

**After (Correct):**
```python
from psycopg.rows import dict_row

# Must use from_conn_string OR manual connection with required params
with PostgresSaver.from_conn_string(DB_URI) as checkpointer:
    checkpointer.setup()
    graph = builder.compile(checkpointer=checkpointer)
```

### FIX 3: Human Gate Pattern

**Before (Incomplete):**
```python
human_decision = interrupt(summary)
if human_decision["approved"]:
    ...
```

**After (Correct with Command):**
```python
from langgraph.types import interrupt, Command
from typing import Literal

def human_gate_node(state) -> Command[Literal["continue", "abort"]]:
    is_approved = interrupt({
        "phase": state["phase"],
        "findings": state["findings"],
        "question": "Approve proceeding to next phase?"
    })

    if is_approved:
        return Command(goto="continue")
    else:
        return Command(goto="abort")
```

### FIX 4: Add langgraph.json for Studio

**Add to project root:**
```json
{
  "dependencies": ["./"],
  "graphs": {
    "pentest": "./src/graph/builder.py:build_graph"
  },
  "env": ".env"
}
```

### FIX 5: DVWA Docker Image

**Before:**
```yaml
dvwa:
  image: vulnerables/web-dvwa:latest
```

**After (More reliable):**
```yaml
dvwa:
  image: vulnerables/web-dvwa
  # Note: :latest tag sometimes has issues, base image is more stable
```

---

## 10. Summary of Required Updates to Phase 1 Plan

| Task | Update Required |
|------|-----------------|
| Task 6: DB Connection | Add `row_factory=dict_row` and `autocommit=True` |
| Task 7: Graph Builder | Update to use Command pattern for conditional edges |
| Task 8: Runner | Fix PostgresSaver instantiation |
| Task 9: MCP Client | Remove async context manager pattern |
| NEW: Add langgraph.json | Required for LangGraph Studio |
| Task 4: Docker | Verify DVWA image stability |

---

## 11. Reference Links

### Official Documentation
- [LangGraph Docs](https://langchain-ai.github.io/langgraph/)
- [LangSmith Docs](https://docs.langchain.com/langsmith/)
- [MCP Adapters GitHub](https://github.com/langchain-ai/langchain-mcp-adapters)
- [PostgresSaver PyPI](https://pypi.org/project/langgraph-checkpoint-postgres/)

### Security Tools
- [MCP for Security](https://github.com/cyproxio/mcp-for-security)
- [Strix Framework](https://github.com/usestrix/strix)
- [PentAGI](https://github.com/vxcontrol/pentagi)
- [DVWA](https://github.com/digininja/DVWA)

### Tutorials
- [Human-in-the-Loop Blog](https://blog.langchain.com/making-it-easier-to-build-human-in-the-loop-agents-with-interrupt/)
- [PostgreSQL with LangGraph](https://medium.com/@sajith_k/using-postgresql-with-langgraph-for-state-management-and-vector-storage-df4ca9d9b89e)
