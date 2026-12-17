"""Process entry. Uvicorn is imported in ``main`` only.

Settings come from the environment: ``WWAA_UI_BIND``, ``WWAA_NODE_URL``,
``WWAA_APP_TOKEN``, ``WWAA_PUBLIC_ORIGIN``. An empty node URL runs the
in-memory fixture so the screens can be opened with no node.
"""


def main() -> None:
    """Bind the guest UI. The import stays inside this function."""
    import uvicorn

    from wwaaa_client.app import build_port, create_app
    from wwaaa_client.settings import Settings

    settings = Settings.from_env()
    host, port = settings.bind_host_port()
    uvicorn.run(create_app(build_port(settings), settings), host=host, port=port)


if __name__ == "__main__":
    main()
