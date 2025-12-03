"""Configuration management."""
import os
from pathlib import Path

from dotenv import load_dotenv

# Load .env file if it exists
env_path = Path(__file__).parent.parent / ".env"
if env_path.exists():
    load_dotenv(env_path)


def configure_langsmith() -> None:
    """Configure LangSmith tracing."""
    os.environ.setdefault("LANGCHAIN_TRACING_V2", "true")
    os.environ.setdefault("LANGCHAIN_PROJECT", "redflow-pentest")

    if not os.environ.get("LANGCHAIN_API_KEY"):
        print("Warning: LANGCHAIN_API_KEY not set. Tracing disabled.")
        os.environ["LANGCHAIN_TRACING_V2"] = "false"


def get_anthropic_api_key() -> str:
    """Get Anthropic API key."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise ValueError("ANTHROPIC_API_KEY environment variable not set")
    return key
