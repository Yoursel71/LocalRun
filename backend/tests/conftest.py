import atexit
import os
import shutil
import tempfile

_test_data = tempfile.mkdtemp(prefix="localrun-tests-")
os.environ["LOCALRUN_DATA_DIR"] = _test_data
os.environ["LOCALRUN_SANDBOX_DIR"] = os.path.join(_test_data, "sandbox")
atexit.register(shutil.rmtree, _test_data, ignore_errors=True)

# Starlette's TestClient reports its peer as "testclient", which is not a loopback address.
os.environ["LOCALRUN_ALLOW_REMOTE_UI"] = "1"

# Tests write to the database directly, so the schema must exist whichever file runs first.
from localrun.db import init_db  # noqa: E402

init_db()
