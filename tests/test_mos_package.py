"""The MOS account command must fail closed when owner selection is ambiguous."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


def account_command(database, payload):
    env = {**os.environ, 'DATABASE_PATH': str(database), 'PYTHONPATH': str(ROOT)}
    result = subprocess.run(
        [sys.executable, str(ROOT / '.mos/mos-account')], input=json.dumps(payload),
        text=True, capture_output=True, env=env, cwd=database.parent, timeout=30,
    )
    assert not result.stderr
    return result.returncode, json.loads(result.stdout)


@pytest.mark.parametrize('payload', [[], None, {'username': [], 'password': 123}])
def test_mos_rejects_invalid_account_structure(web_database, payload):
    code, answer = account_command(web_database, payload)
    assert code == 1 and answer['error'] == 'invalid-input'


def test_mos_refuses_ambiguous_owner_without_changing_accounts(web_database):
    from django.contrib.auth import get_user_model
    from sitewatcher.webapp.models import Workspace

    for number in (1, 2):
        user = get_user_model().objects.create_user(username=f'owner-{number}',
                                                  password=secrets.token_urlsafe(24))
        Workspace.objects.create(user=user, owner_id=number)
    before = list(get_user_model().objects.values_list('username', 'password'))
    code, answer = account_command(web_database, {
        'username': 'replacement', 'email': '', 'password': secrets.token_urlsafe(24),
    })
    assert code == 1 and answer['error'] == 'ambiguous-owner'
    assert list(get_user_model().objects.values_list('username', 'password')) == before


def test_mos_creates_owner_and_preserves_unchanged_password_hash(web_database):
    from django.contrib.auth import get_user_model
    from sitewatcher.webapp.models import Workspace

    payload = {'username': 'mos-owner', 'email': 'owner@example.test',
               'password': secrets.token_urlsafe(24)}
    assert account_command(web_database, payload) == (0, {'result': 'created'})
    workspace = Workspace.objects.select_related('user').get()
    assert workspace.notification_email == payload['email']
    assert workspace.user.check_password(payload['password'])
    previous_hash = workspace.user.password
    assert account_command(web_database, payload) == (0, {'result': 'updated'})
    workspace.user.refresh_from_db()
    assert workspace.user.password == previous_hash
    assert account_command(web_database, {**payload, 'password': '123'})[0] == 1
    assert get_user_model().objects.get().password == previous_hash


@pytest.mark.parametrize('stop_worker', [False, True])
def test_mos_supervisor_stops_both_children(tmp_path, stop_worker):
    import signal
    import time

    executable = tmp_path / 'sitewatcher'
    executable.write_text(
        f'#!{sys.executable}\n'
        'import os, time\nfrom pathlib import Path\n'
        'kind = __import__("sys").argv[1]\n'
        'Path(os.environ["TEST_PID_DIR"], kind).write_text(str(os.getpid()))\n'
        'while True:\n'
        '    if kind == "worker": Path(os.environ["SITEWATCHER_WORKER_HEARTBEAT"]).touch()\n'
        '    time.sleep(0.05)\n'
    )
    executable.chmod(0o755)
    env = {**os.environ, 'PATH': str(tmp_path) + os.pathsep + os.environ['PATH'],
           'TEST_PID_DIR': str(tmp_path),
           'SITEWATCHER_WORKER_HEARTBEAT': str(tmp_path / 'heartbeat')}
    process = subprocess.Popen([sys.executable, str(ROOT / '.mos/entrypoint.sh')], env=env)
    try:
        deadline = time.monotonic() + 10
        while not all((tmp_path / name).exists() for name in ('worker', 'web')):
            assert time.monotonic() < deadline
            time.sleep(0.02)
        pids = [int((tmp_path / name).read_text()) for name in ('worker', 'web')]
        if stop_worker:
            os.kill(pids[0], signal.SIGKILL)
        else:
            process.terminate()
        assert process.wait(timeout=15) == int(stop_worker)
        for pid in pids:
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
        assert not (tmp_path / 'heartbeat').exists()
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=15)
