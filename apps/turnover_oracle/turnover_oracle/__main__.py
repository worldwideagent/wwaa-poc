"""Entry point for `python -m turnover_oracle`.

Reads `WWAA_UI_BIND`, `WWAA_NODE_URL`, `WWAA_APP_TOKEN`, and `WWAA_PUBLIC_ORIGIN`
from the environment and serves Maya's publisher page via uvicorn.
"""

from __future__ import annotations

import uvicorn

from turnover_oracle.app import create_app
from turnover_oracle.config import AppSettings


def main() -> None:
    """Start the turnover_oracle ASGI server."""
    settings = AppSettings.from_env()
    start_loop = bool(settings.node_url and settings.app_token)
    app = create_app(settings=settings, start_handler_loop=start_loop)
    uvicorn.run(
        app,
        host=settings.bind_host,
        port=settings.bind_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
