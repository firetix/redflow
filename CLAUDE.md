# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

RedFlow is an AI-Orchestrated Pentesting Operator that combines LangGraph for workflow orchestration, Claude for decision-making, and MCP (Model Context Protocol) for security tool integration. Human operators maintain control via mandatory approval gates.

**Goal:** Prove technical feasibility of full Recon→Exploit chain against local vulnerable VMs (DVWA/Metasploitable).

**Success Criteria:**
- Input target IP → AI runs recon → Human approves
- AI scans for vulns → finds SQLi → Human approves exploitation
- AI exploits → extracts data → Report generated
- All steps visible in LangSmith Studio

**Current Status:** Phase 1 Foundation complete, Phase 2 (Recon Loop) in planning.

## Build & Development Commands

```bash
# Install with dev dependencies
uv sync --all-extras

# Run all tests
uv run pytest

# Run single test file
uv run pytest tests/test_integration.py -v

# Run specific test
uv run pytest tests/test_integration.py::TestFullGraphExecution::test_graph_executes_all_phases_when_approved

# Lint/format
uv run ruff check .

# Run CLI
uv run python -m src scan <TARGET> --auto-approve
uv run python -m src lab
```

## Lab Environment

```bash
cd lab && docker-compose up -d    # Start PostgreSQL + DVWA
docker-compose down -v            # Cleanup
```

- PostgreSQL: `postgresql://redflow:redflow@localhost:5432/redflow`
- DVWA: `http://localhost:8080` (admin/password)

## Architecture

### Graph Execution Flow

```
┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  Target  │───▶│  Recon   │───▶│  Vuln    │───▶│  Exploit │
│  Input   │    │  Node    │    │  Node    │    │  Node    │
└──────────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
                     │               │               │
                     ▼               ▼               ▼
                ┌─────────┐    ┌─────────┐    ┌─────────┐
                │ Human   │    │ Human   │    │ Post-   │
                │ Gate 1  │    │ Gate 2  │    │ Exploit │
                └─────────┘    └─────────┘    └─────────┘
```

Human gates use LangGraph's `interrupt()` to pause for approval. Rejection aborts the workflow.

### Key Modules

| Module | Purpose |
|--------|---------|
| `src/graph/state.py` | PentestState TypedDict with Finding, Credential schemas |
| `src/graph/builder.py` | Constructs LangGraph workflow with nodes and edges |
| `src/graph/runner.py` | Orchestrates graph execution with LangSmith tracing |
| `src/graph/nodes/` | Phase node implementations (recon, vuln_scan, exploit, human_gate) |
| `src/db/models.py` | SQLAlchemy ORM (Engagement, FindingRecord, ScanHistory) |
| `src/tools/mcp_client.py` | MCP server config for security tools |
| `src/tools/native/` | Custom tools: scope validation, parsers, reporting |
| `src/api/cli.py` | Typer CLI with `scan` and `lab` commands |

### Hybrid Tool Architecture

**MCP Servers (don't reinvent):**
- `@cyproxio/mcp-for-security` — nmap, nuclei, sqlmap, ffuf, masscan
- `@mark3labs/nuclei-mcp` — dedicated nuclei server

**Native Tools (custom logic):**
- `validate_scope()` — reject out-of-scope targets
- `parse_findings()` — structure raw tool output
- `check_human_gate()` — interrupt for approval
- `generate_report()` — markdown output

### Safety Features

| Feature | Implementation |
|---------|----------------|
| Scope enforcement | Every tool call validates target against scope |
| Scan deduplication | `scan_history` prevents redundant scans |
| Kill switch | Set `status = 'aborted'` → all nodes check before executing |
| Audit log | Every tool invocation logged with timestamp, input, output |

## Implementation Phases

| Phase | Validation | Status |
|-------|------------|--------|
| 1: Foundation | Graph runs in LangSmith Studio | Complete |
| 2: Recon Loop | Finds open ports on DVWA | In Progress |
| 3: Vuln + Exploit | Finds and exploits SQLi in DVWA | Planned |
| 4-5: Post-Exploit | Full chain with report generation | Planned |

## Environment Variables

Required in `.env` (see `.env.example`):
- `ANTHROPIC_API_KEY` - Claude API key
- `DATABASE_URL` - PostgreSQL connection string
- `LANGCHAIN_API_KEY` - LangSmith for observability

## Testing Patterns

- Database tests use in-memory SQLite fixtures
- Integration tests use `auto_approve=True` for full graph execution
- pytest-asyncio handles async graph operations
