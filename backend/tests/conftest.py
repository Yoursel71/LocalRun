import atexit
import os
import shutil
import tempfile

_test_data = tempfile.mkdtemp(prefix="localrun-tests-")
os.environ["LOCALRUN_DATA_DIR"] = _test_data
atexit.register(shutil.rmtree, _test_data, ignore_errors=True)

# Starlette's TestClient reports its peer as "testclient", which is not a loopback address.
os.environ["LOCALRUN_ALLOW_REMOTE_UI"] = "1"
