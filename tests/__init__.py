"""WebRecon test package.

The test suite uses an isolated SQLite database so collector route tests never
write into the application's real assessment history.  Individual tests can
still point ``WEBRECON_DB_PATH`` at their own temporary file before importing
``app`` or constructing a repository.

``unittest discover -s tests`` imports test modules as top-level modules, so
this package is not imported automatically.  Test modules that import the Flask
app must import ``tests`` (or ``tests.fixtures``) first to configure the
isolated path before ``app`` constructs its repository.
"""

import os
import tempfile

_TEST_STORAGE = tempfile.TemporaryDirectory(prefix="webrecon-tests-")
os.environ.setdefault(
    "WEBRECON_DB_PATH",
    os.path.join(_TEST_STORAGE.name, "assessments.sqlite3"),
)
