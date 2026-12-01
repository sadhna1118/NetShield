"""Production WSGI entrypoint for NetShield on Windows using Waitress."""

from __future__ import annotations

import config
from app import app
from waitress import serve

if __name__ == "__main__":
    print(
        f"Starting NetShield WSGI server on http://{config.Config.HOST}:{config.Config.PORT}",
        flush=True,
    )
    serve(
        app,
        host=config.Config.HOST,
        port=config.Config.PORT,
        threads=6,
        ident="NetShield",
    )
