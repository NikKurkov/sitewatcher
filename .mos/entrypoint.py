#!/usr/bin/env python3
"""Keep the shared-volume web and worker processes healthy, or restart the container."""
from contextlib import suppress
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from threading import Event

stopping = Event()
for signum in (signal.SIGTERM, signal.SIGINT):
    signal.signal(signum, lambda *_: stopping.set())
if os.getenv('MOS_APP_SCHEME') == 'https':
    os.environ['SITEWATCHER_WEB_HTTPS'] = '1'
heartbeat = Path(os.environ.setdefault(
    'SITEWATCHER_WORKER_HEARTBEAT', '/tmp/sitewatcher-worker-heartbeat',
))
heartbeat.unlink(missing_ok=True)
children = []
exit_code = 0
try:
    children.append(subprocess.Popen(['sitewatcher', 'worker'], start_new_session=True))
    children.append(subprocess.Popen(sys.argv[1:] or ['sitewatcher', 'web'],
                                     start_new_session=True))
    started = time.monotonic()
    while not stopping.wait(1):
        if any(child.poll() is not None for child in children):
            exit_code = 1
            break
        if time.monotonic() - started > 60:
            try:
                fresh = 0 <= time.time() - heartbeat.stat().st_mtime <= 60
            except OSError:
                fresh = False
            if not fresh:
                exit_code = 1
                break
finally:
    for child in children:
        if child.poll() is None:
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
                # A stopped worker must be allowed to handle termination too.
                os.killpg(child.pid, signal.SIGCONT)
    for child in children:
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait()
    heartbeat.unlink(missing_ok=True)
sys.exit(exit_code)
