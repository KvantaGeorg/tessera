"""Runtime configuration.

Everything is read from environment variables once, when the module is first
imported. Each value has a default that suits a developer's own machine.
"""

import os


def _text(variable: str, default: str = "") -> str:
    return os.getenv(variable, default)


def _url(variable: str, default: str = "") -> str:
    """A base URL, normalised to have no trailing slash."""
    return _text(variable, default).rstrip("/")


def _number(variable: str, default: int) -> int:
    return int(_text(variable, str(default)))


def _switch(variable: str, default: bool) -> bool:
    """True only when the variable spells ``true`` (any letter case)."""
    return _text(variable, "true" if default else "false").lower() == "true"


def _items(variable: str, default: str = "") -> list[str]:
    """A comma-separated list with blanks and surrounding spaces removed."""
    pieces = (piece.strip() for piece in _text(variable, default).split(","))
    return [piece for piece in pieces if piece]


# Models offered in the picker unless AGENT_ALLOWED_MODELS says otherwise.
_STOCK_MODELS = ",".join(
    f"ollama:{tag}"
    for tag in (
        "qwen2.5-coder:14b",
        "qwen2.5-coder:32b",
        "llama3.3:70b",
        "mistral-small:24b",
        "gemma3:12b",
    )
)


class Settings:
    def __init__(self) -> None:
        self._load_service()
        self._load_github()
        self._load_pipeline()
        self._load_live_probing()
        self._load_gateway()
        self._load_agent()

    def _load_service(self) -> None:
        self.app_name = _text("TESSERA_APP_NAME", "tessera-engine")
        self.environment = _text("TESSERA_ENV", "development")
        self.database_url = _text(
            "DATABASE_URL", "postgresql://tessera:tessera@localhost:5432/tessera"
        )
        self.redis_url = _text("REDIS_URL", "redis://localhost:6379/0")
        self.cors_origins = _items("CORS_ORIGINS", "http://localhost:3001")
        self.dashboard_url = _url("TESSERA_DASHBOARD_URL", "http://localhost:3001")
        self.settings_token = _text("TESSERA_SETTINGS_TOKEN")
        # Single-user mode: check folders on this computer, in this process,
        # with whatever scanners happen to be installed. GitHub and the job
        # queue stay out of the picture.
        self.local_mode = _switch("TESSERA_LOCAL_MODE", False)

    def _load_github(self) -> None:
        self.github_webhook_secret = _text("GITHUB_WEBHOOK_SECRET")
        self.github_app_id = _text("GITHUB_APP_ID")
        # The PEM key usually arrives on one line with escaped newlines.
        self.github_private_key = _text("GITHUB_PRIVATE_KEY").replace("\\n", "\n")
        self.github_api_url = _text("GITHUB_API_URL", "https://api.github.com")
        self.tracked_repositories = _items("TESSERA_TRACKED_REPOSITORIES")

    def _load_pipeline(self) -> None:
        self.queue_enabled = _switch("TESSERA_QUEUE_ENABLED", False)
        self.worker_concurrency = _number("TESSERA_WORKER_CONCURRENCY", 4)
        self.scan_workspace = _text("TESSERA_SCAN_WORKSPACE", "/tmp/tessera-scans")
        self.auto_analysis_enabled = _switch("TESSERA_AUTO_ANALYSIS", True)
        self.agent_scan_planning_enabled = _switch("TESSERA_AGENT_SCAN_PLANNING", True)

    def _load_live_probing(self) -> None:
        self.dast_queue_key = _text("TESSERA_DAST_QUEUE_KEY", "tessera:dast_jobs")
        self.dast_timeout_seconds = _number("TESSERA_DAST_TIMEOUT_SECONDS", 300)
        self.docker_network = _text("TESSERA_DOCKER_NETWORK", "tessera_default")
        self.runtime_mode = _text("TESSERA_RUNTIME_MODE", "auto").lower()
        self.runtime_health_timeout_seconds = _number(
            "TESSERA_RUNTIME_HEALTH_TIMEOUT_SECONDS", 45
        )
        self.zap_image = _text("TESSERA_ZAP_IMAGE", "zaproxy/zap-stable")
        self.zap_spider_minutes = _number("TESSERA_ZAP_SPIDER_MINUTES", 2)
        self.zap_active_minutes = _number("TESSERA_ZAP_ACTIVE_MINUTES", 5)
        self.zap_full_timeout_seconds = _number("TESSERA_ZAP_FULL_TIMEOUT_SECONDS", 600)

    def _load_gateway(self) -> None:
        self.gateway_api_url = _url(
            "AGENT_GATEWAY_API_URL", "http://host.docker.internal:8642/v1"
        )
        self.gateway_api_key = _text("AGENT_GATEWAY_API_KEY")
        self.gateway_timeout_seconds = _number("AGENT_GATEWAY_TIMEOUT_SECONDS", 420)
        self.gateway_dashboard_url = _url("AGENT_GATEWAY_DASHBOARD_URL")
        self.gateway_session_prefix = _text("AGENT_GATEWAY_SESSION_PREFIX", "tessera:repo")

    def _load_agent(self) -> None:
        self.agent_provider = _text("AGENT_PROVIDER", "ollama")
        self.agent_model = _text("AGENT_MODEL", "qwen2.5-coder:14b")
        self.agent_allowed_models = _items("AGENT_ALLOWED_MODELS", _STOCK_MODELS)
        self.agent_base_url = _text("AGENT_BASE_URL", "http://127.0.0.1:11434/v1")
        self.agent_api_key = _text("AGENT_API_KEY")
        # Hosted providers accept "json_object". Some local servers (LM Studio
        # among them) refuse it and need "none"; the reply is parsed as JSON
        # regardless of this setting.
        self.agent_response_format = _text("AGENT_RESPONSE_FORMAT", "json_object")
        self.agent_timeout_seconds = _number("AGENT_TIMEOUT_SECONDS", 90)


settings = Settings()
