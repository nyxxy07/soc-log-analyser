"""Application entry point for local development and WSGI servers."""

import os

from soc_analyser import create_app

app = create_app()

if __name__ == "__main__":
    render_port = os.environ.get("PORT")
    app.run(
        host="0.0.0.0" if render_port else "127.0.0.1",
        port=int(render_port or 5000),
        debug=render_port is None,
    )
