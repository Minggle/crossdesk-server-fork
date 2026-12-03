"""Provision an isolated two-user desktop lab INSIDE the disposable instabox.

Runs as its normal sudo-enabled user. No installed application is changed.
Uses the built fixture, two Xvfb displays, and two separate unprivileged users.
"""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time

ROOT = Path('/data/home/account-desktop-lab')
CLIENT = Path('/data/home/crossdesk-client/build/linux/x86_64/release')
SERVER = Path('/data/home/server-build/credential_server_fixture')


def start(name, args, env=None):
    pidfile = ROOT / (name + '.pid')
    if pidfile.exists():
        pid = int(pidfile.read_text())
        try:
            os.kill(pid, 0)
            raise RuntimeError(f'{name} already running as {pid}; inspect it before restarting')
        except ProcessLookupError:
            pass
    log = (ROOT / (name + '.log')).open('ab')
    proc = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    pidfile.write_text(str(proc.pid))
    log.close()
    return proc


def main():
    ROOT.mkdir(exist_ok=True)
    certs = ROOT / 'server'
    certs.mkdir(exist_ok=True)
    cert = certs / 'api.crossdesk.cn_bundle.crt'
    if not cert.exists():
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(certs / 'api.crossdesk.cn.key'), '-out', str(cert),
            '-days', '2', '-subj', '/CN=CrossDesk isolated lab',
            '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    env = os.environ.copy()
    env.update(CROSSDESK_ICE_SERVERS='[]', ADMIN_USERNAME='', ADMIN_PASSWORD='')
    clients_only = '--clients-only' in sys.argv
    if not clients_only:
        start('server', [str(SERVER), '19099', str(certs)], env)
    participants = []
    for index, role in enumerate(['host', 'controller']):
        user = 'cdqa-' + role
        directory = ROOT / role
        try:
            pwd.getpwnam(user)
        except KeyError:
            subprocess.run(['sudo', 'useradd', '--create-home', '--home-dir', str(directory), user], check=True)
        for folder in ['config', 'cache/CrossDesk', 'runtime']:
            subprocess.run(['sudo', '-u', user, 'mkdir', '-p', str(directory / folder)], check=True)
        subprocess.run(['sudo', 'chmod', '700', str(directory / 'runtime')], check=True)
        config = directory / 'cache/CrossDesk/config.ini'
        if not subprocess.run(['sudo', 'test', '-e', str(config)]).returncode == 0:
            data = ('[Settings]\nlanguage=0\nenable_self_hosted=true\nsignal_server_host=127.0.0.1\n'
                    'signal_server_port=19099\nenable_autostart=false\nenable_daemon=false\n'
                    'enable_ip_direct=false\nconnection_mode=id\n')
            subprocess.run(['sudo', '-u', user, 'tee', str(config)], input=data.encode(), check=True, stdout=subprocess.DEVNULL)
        display = ':' + str(101 + index)
        if not clients_only:
            start(role + '-xvfb', ['sudo', '-u', user, 'Xvfb', display, '-screen', '0', '1280x900x24', '-ac', '-nolisten', 'tcp'])
        deadline = time.monotonic() + 10
        while subprocess.run(['env', 'DISPLAY='+display, 'xdpyinfo'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            if time.monotonic() >= deadline:
                raise RuntimeError('Xvfb did not start')
            time.sleep(.1)
        if not clients_only:
            start(role + '-wm', ['sudo', '-u', user, 'env', 'DISPLAY='+display, 'openbox'])
        command = ['sudo', '-u', user, 'env', 'DISPLAY='+display,
                   'XDG_CONFIG_HOME='+str(directory/'config'), 'XDG_CACHE_HOME='+str(directory/'cache'),
                   'XDG_RUNTIME_DIR='+str(directory/'runtime'), 'SSL_CERT_FILE='+str(cert),
                   'SLINT_BACKEND=winit-software', 'LD_LIBRARY_PATH='+str(CLIENT),
                   'SDL_AUDIO_DRIVER=dummy', 'SDL_AUDIODRIVER=dummy', 'LIBGL_ALWAYS_SOFTWARE=1',
                   'dbus-run-session', '--', str(CLIENT/'crossdesk')]
        process = start(role + '-client', command)
        participants.append(dict(role=role, user=user, display=display, pid=process.pid))
    print(json.dumps(dict(root=str(ROOT), participants=participants)))


if __name__ == '__main__':
    main()
