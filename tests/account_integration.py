"""Real TLS/WSS account + signed-device + Join integration, isolated fixture only.

python3 tests/account_integration.py --binary /path/to/credential_server_fixture
Requires websockets >= 15, cryptography, openssl. Does not access installed services.
"""
import argparse
import asyncio
import json
from pathlib import Path
import sqlite3
import ssl
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from credential_server_integration import Server


class VerifiedServer(Server):
    def __init__(self, binary, directory):
        super().__init__(binary, directory)
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(directory / 'api.crossdesk.cn.key'),
            '-out', str(directory / 'api.crossdesk.cn_bundle.crt'),
            '-days', '1', '-subj', '/CN=localhost',
            '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.ssl = ssl.create_default_context(cafile=str(directory / 'api.crossdesk.cn_bundle.crt'))


async def receive(ws, kind, request_id=None):
    async with asyncio.timeout(15):
        while True:
            reply = json.loads(await ws.recv())
            if reply.get('type') == kind and (request_id is None or reply.get('request_id') == request_id):
                return reply


async def signed_login(ws, key, identity='', password=''):
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    request = {'type': 'login', 'user_id': identity, 'device_key': {'version': 1, 'public_key': public}}
    await ws.send(json.dumps(request))
    challenge = await receive(ws, 'login_challenge')
    assert challenge['user_id'] == identity
    transcript = json.dumps(['crossdesk.device-login.v1', identity, public, challenge['nonce']], separators=(',', ':'))
    request['device_key'].update(nonce=challenge['nonce'], signature=key.sign(transcript.encode()).hex())
    if challenge['password_required']:
        request['user_id'] += '@' + password
    await ws.send(json.dumps(request))
    result = await receive(ws, 'login')
    assert result['status'] == 'success', result
    assert result['device_key_version'] == 1
    parts = result['user_id'].split('@', 1)
    return parts[0], parts[1] if len(parts) == 2 else password


async def run(binary, output):
    server = VerifiedServer(binary, output)
    sockets = []
    sequence = 0
    async def socket():
        ws = await server.connect(); sockets.append(ws); return ws
    async def account(ws, action, **fields):
        nonlocal sequence
        sequence += 1
        rid = f'account-{sequence}'
        await ws.send(json.dumps(dict(type='account_request', action=action, request_id=rid, **fields)))
        reply = await receive(ws, 'account_response', rid)
        assert reply['action'] == action
        return reply
    async def join(ws, identity, target, password, rid):
        await ws.send(json.dumps(dict(type='join_transmission', user_id=identity,
                                     transmission_id=target+'@'+password, request_id=rid)))
    try:
        await server.start()
        host_ws, control_ws, intruder_ws = await socket(), await socket(), await socket()
        host_key, control_key, intruder_key = (Ed25519PrivateKey.generate() for _ in range(3))
        host, host_password = await signed_login(host_ws, host_key)
        controller, _ = await signed_login(control_ws, control_key)
        intruder, _ = await signed_login(intruder_ws, intruder_key)
        await host_ws.send(json.dumps(dict(type='client_info', version='account-test', platform='linux')))
        owner = await account(control_ws, 'register', username='integration-owner', password='integration-password')
        assert owner['ok'], owner
        token = owner['token']
        other = await account(intruder_ws, 'register', username='integration-other', password='other-account-password')
        assert other['ok'], other
        foreign_token = other['token']
        assert (await account(intruder_ws, 'list', token=token))['error'] == 'session_expired'
        assert (await account(control_ws, 'bind', token=token, device_id=host, device_password='bad'))['error'] == 'invalid_device_credentials'
        linked = await account(control_ws, 'bind', token=token, device_id=host, device_password=host_password, label='办公室电脑')
        assert linked['ok'] and linked['devices'][0]['device_id'] == host, linked
        assert linked['devices'][0]['online'] and linked['devices'][0]['platform'] == 'linux', linked
        assert (await account(intruder_ws, 'list', token=foreign_token))['devices'] == []
        assert (await account(intruder_ws, 'unbind', token=foreign_token, device_id=host))['error'] == 'device_not_linked'
        ticket_reply = await account(control_ws, 'connect', token=token, device_id=host)
        assert ticket_reply['ok'], ticket_reply
        ticket = ticket_reply['ticket']
        attacker = await socket()
        await signed_login(attacker, intruder_key, 'C-'+intruder)
        await join(attacker, 'C-'+intruder, host, ticket, 'stolen-ticket')
        failure = await receive(attacker, 'user_join_transmission')
        assert failure['status'] == 'failed', failure
        viewer = await socket()
        await signed_login(viewer, control_key, 'C-'+controller)
        await join(viewer, 'C-'+controller, host, ticket, 'account-connect')
        notification = await receive(host_ws, 'user_join_transmission')
        assert notification['status'] == 'success' and notification['user_id'] == 'C-'+controller, notification
        # The same ticket in a distinct Join request is rejected, even if it has
        # already established an entry in the original session routing table.
        await join(viewer, 'C-'+controller, host, ticket, 'replay-ticket')
        assert (await receive(viewer, 'user_join_transmission'))['status'] == 'failed'
        outstanding = await account(control_ws, 'connect', token=token, device_id=host)
        assert (await account(control_ws, 'unbind', token=token, device_id=host))['ok']
        await join(viewer, 'C-'+controller, host, outstanding['ticket'], 'unbound-ticket')
        assert (await receive(viewer, 'user_join_transmission'))['status'] == 'failed'
        # Existing guest-by-password access continues to work after unbinding.
        await join(attacker, 'C-'+intruder, host, host_password, 'legacy-password')
        assert (await receive(host_ws, 'user_join_transmission'))['status'] == 'success'
        assert (await account(control_ws, 'bind', token=token, device_id=host, device_password=host_password))['ok']
        assert (await account(control_ws, 'password', token=token, current_password='integration-password', new_password='replacement-password'))['ok']
        assert (await account(control_ws, 'resume', token=token))['error'] == 'session_expired'
        login = await account(control_ws, 'login', username='INTEGRATION-OWNER', password='replacement-password')
        assert login['ok'], login
        token = login['token']
        # Ensure storage contains hashes only, never recoverable credentials.
        with sqlite3.connect(output / 'test.db') as db:
            accounts = db.execute('SELECT password_hash FROM accounts').fetchall()
            sessions = db.execute('SELECT token_hash FROM account_sessions').fetchall()
            assert all(row[0].startswith('argon2id$') for row in accounts)
            assert all(row[0] != token and row[0] != foreign_token for row in sessions)
        await asyncio.gather(*(ws.close() for ws in sockets)); sockets.clear()
        await server.stop()
        await server.start()
        reconnect = await socket()
        await signed_login(reconnect, control_key, controller)
        assert (await account(reconnect, 'resume', token=token))['ok']
        assert (await account(reconnect, 'list', token=token))['devices'][0]['device_id'] == host
        assert (await account(reconnect, 'logout', token=token))['ok']
        assert (await account(reconnect, 'list', token=token))['error'] == 'session_expired'
        # A legacy password-only identity is still a valid remote guest, but
        # cannot manufacture the device proof required for account sessions.
        legacy = await socket()
        await legacy.send(json.dumps(dict(type='login', user_id='')))
        assert (await receive(legacy, 'login'))['status'] == 'success'
        assert (await account(legacy, 'login', username='integration-owner', password='replacement-password'))['error'] == 'device_authentication_required'
        for log in output.glob('stdout-*.log'):
            text = log.read_text()
            assert token not in text and ticket not in text and 'replacement-password' not in text
        print(json.dumps({'result': 'PASS', 'tls_verification': True,
            'cases': ['signed device login', 'register/login', 'account isolation', 'password-verified association',
                      'presence metadata', 'real Join ticket delivery', 'stolen ticket', 'replay', 'unbind revocation',
                      'guest password compatibility', 'password rotation', 'hashed storage', 'restart persistence',
                      'logout revocation', 'legacy identity rejected', 'no credentials in logs']}), flush=True)
    finally:
        await asyncio.gather(*(ws.close() for ws in sockets), return_exceptions=True)
        await server.stop()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    if args.output:
        asyncio.run(run(binary, args.output))
    else:
        with tempfile.TemporaryDirectory(prefix='crossdesk-account-integration-') as directory:
            asyncio.run(run(binary, Path(directory)))
