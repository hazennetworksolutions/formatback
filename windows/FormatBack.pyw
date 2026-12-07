"""FormatBack launcher (double-click). Opens the app window; asks for administrator rights once."""
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

try:
    from winsaver import app
    app.ensure_shortcut()
    sys.exit(app.launch())
except Exception:  # noqa: BLE001
    os.makedirs(os.path.join(HERE, "state"), exist_ok=True)
    with open(os.path.join(HERE, "state", "launcher_error.txt"), "w", encoding="utf-8") as f:
        traceback.print_exc(file=f)
    raise
