import atexit
import os
import shutil
import tempfile

_test_data = tempfile.mkdtemp(prefix="localrun-tests-")
os.environ["LOCALRUN_DATA_DIR"] = _test_data
atexit.register(shutil.rmtree, _test_data, ignore_errors=True)
