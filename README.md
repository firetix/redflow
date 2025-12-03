# RedFlow

AI-Orchestrated Pentesting Operator using LangGraph, Claude, and MCP.

RedFlow automates penetration testing workflows while keeping humans in the loop. It uses LangGraph for orchestration, Claude for decision-making, and MCP (Model Context Protocol) to integrate security tools like nmap, nuclei, and sqlmap.

## Features

- **Graph-based workflow** — Recon → Vuln Scan → Exploit → Post-Exploit with state checkpoints
- **Human approval gates** — Mandatory review before exploitation phases
- **MCP tool integration** — Leverages existing security tool servers
- **Full observability** — LangSmith Studio for debugging, replay, and prompt tuning
- **Scope enforcement** — Every tool call validated against allowed targets

## Quick Start

### Prerequisites

- Python 3.11+
- [uv](https://github.com/astral-sh/uv) package manager
- Docker & Docker Compose
- Node.js (for MCP servers)

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/redflow.git
cd redflow

# Install dependencies
uv sync --all-extras

# Copy environment template
cp .env.example .env
# Edit .env with your API keys
```

### Start Lab Environment

```bash
cd lab
docker-compose up -d
```

This starts:
- PostgreSQL on `localhost:5432`
- DVWA (Damn Vulnerable Web Application) on `http://localhost:8080`

Initialize DVWA:
1. Navigate to `http://localhost:8080`
2. Login with `admin` / `password`
3. Click "Create / Reset Database"
4. Set Security Level to "Low"

### Run a Scan

```bash
# Scan with auto-approval (for testing)
uv run python -m src scan 127.0.0.1 --auto-approve

# Scan with manual approval gates
uv run python -m src scan 192.168.1.100 --scope 192.168.1.0/24
```

## Architecture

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
                     │               │
                     ▼               ▼
              ┌─────────────────────────────┐
              │        MCP Client           │
              │       (Tool Router)         │
              └──────────┬──────────────────┘
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
   ┌─────────┐     ┌─────────┐     ┌─────────┐
   │  nmap   │     │ nuclei  │     │ sqlmap  │
   └─────────┘     └─────────┘     └─────────┘
```

### Components

| Component | Technology | Purpose |
|-----------|------------|---------|
| Orchestrator | LangGraph | Graph-based flow with state checkpoints |
| LLM | Claude | Decision-making and tool selection |
| Tools | MCP | Security tool integration |
| State Store | PostgreSQL | Engagement state, findings, history |
| Observability | LangSmith | Visual debugging, replay, prompt playground |

## Development

```bash
# Run tests
uv run pytest

# Run specific test
uv run pytest tests/test_integration.py -v

# Lint
uv run ruff check .

# View lab setup instructions
uv run python -m src lab
```

## Project Structure

```
redflow/
├── src/
│   ├── api/           # CLI interface
│   ├── graph/         # LangGraph workflow
│   │   ├── nodes/     # Phase implementations
│   │   ├── state.py   # PentestState schema
│   │   └── builder.py # Graph construction
│   ├── db/            # SQLAlchemy models
│   └── tools/         # MCP client + native tools
├── tests/             # pytest test suite
├── lab/               # Docker environment (DVWA + PostgreSQL)
└── docs/plans/        # Design documents
```

## Configuration

Create a `.env` file with:

```bash
# Required
ANTHROPIC_API_KEY=sk-ant-...

# Database
DATABASE_URL=postgresql://redflow:redflow@localhost:5432/redflow

# LangSmith (recommended)
LANGCHAIN_TRACING_V2=true
LANGCHAIN_API_KEY=lsv2_pt_...
LANGCHAIN_PROJECT=redflow-pentest
```

## Safety

RedFlow includes multiple safety mechanisms:

- **Scope enforcement** — Tools validate targets against allowed scope
- **Human gates** — Exploitation requires explicit approval
- **Scan deduplication** — Prevents redundant scanning
- **Kill switch** — Abort status halts all operations
- **Audit logging** — Every tool invocation is logged

## Roadmap

- [x] Phase 1: Foundation (LangGraph skeleton, DB models, CLI)
- [ ] Phase 2: Recon Loop (nmap integration, findings parser, human gates)
- [ ] Phase 3: Vuln + Exploit (nuclei, sqlmap, exploitation)
- [ ] Phase 4-5: Post-Exploit (enumeration, credential harvesting, reporting)

## License

MIT
