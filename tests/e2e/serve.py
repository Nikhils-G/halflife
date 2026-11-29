"""Serves the dashboard for the browser tests exactly as Halflife does: same app factory, same content security
policy. The API is answered by fixtures inside the tests, so no sandbox, database or model is needed."""
import os

import uvicorn

from halflife import monitor

uvicorn.run(monitor.create_app({"rt": None}), host="127.0.0.1", port=int(os.environ.get("HALFLIFE_E2E_PORT", "8811")),
            log_level="warning")
