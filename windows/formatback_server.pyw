"""FormatBack app server. Started by FormatBack.pyw with administrator rights; do not start it by hand."""
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))
os.chdir(os.path.dirname(HERE))

try:
    from winsaver import app, core
    rp = int(sys.argv[sys.argv.index("--replace") + 1]) if "--replace" in sys.argv else 0
    if os.environ.get("FORMATBACK_STATE_DIR"):          # set by /api/restart (and tests)
        core.set_state_dir(os.environ["FORMATBACK_STATE_DIR"])
    app.serve(browser=False, replace_pid=rp, port=int(os.environ.get("FORMATBACK_PORT") or 0),
              token=os.environ.get("FORMATBACK_TOKEN") or None)
except Exception:  # noqa: BLE001
    os.makedirs(os.path.join(HERE, "state"), exist_ok=True)
    with open(os.path.join(HERE, "state", "server_error.txt"), "w", encoding="utf-8") as f:
        traceback.print_exc(file=f)
    raise
