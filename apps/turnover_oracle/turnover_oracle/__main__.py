"""Entry point for `python -m turnover_oracle`.

Reads `WWAA_UI_BIND`, `WWAA_NODE_URL`, `WWAA_APP_TOKEN`, `WWAA_APP_TOKEN_FILE`,
and `WWAA_PUBLIC_ORIGIN` from the environment and serves Maya's publisher page
via uvicorn. In node mode, starts the EventPoller background task with the app.
"""

from __future__ import annotations

import uvicorn

from turnover_oracle.app import create_app
from turnover_oracle.config import AppSettings


def main() -> None:
    """Start the turnover_oracle ASGI server."""
    settings = AppSettings.from_env()
    app = create_app(settings=settings, start_handler_loop=settings.is_node_mode)
    uvicorn.run(
        app,
        host=settings.bind_host,
        port=settings.bind_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
