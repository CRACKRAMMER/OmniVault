"""Real FTP boundaries for OmniVault 2.0, using a disposable library."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get('OMNI_VAULT_BINARY', ROOT / 'target/debug/omni-vault'))
MIB = 1024 * 1024
FTP_LIMIT = 100 * MIB
TOKEN = 'disposable-edge-test'
BINARY_CHUNK = bytes(range(256)) * 4096


def encode(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()


class FTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(self, mode):
        super().__init__(('127.0.0.1', 0), FTPHandler)
        self.mode = mode
        self.trace = []
        self.finished = threading.Event()
        self.thread = threading.Thread(target=self.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=2)


class FTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        listener = connection = None
        self.request.settimeout(35)
        try:
            if self.server.mode == 'control-timeout':
                self.server.trace.append({'event': 'accepted-without-greeting'})
                self.server.trace.append({'event': 'control-peer-eof', 'data': self.request.recv(1).hex()})
                return
            self.wfile.write(b'220 Disposable FTP\r\n')
            while line := self.rfile.readline():
                command, _, argument = line.decode().strip().partition(' ')
                self.server.trace.append({'command': command})
                if self.server.mode == 'control-disconnect':
                    self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                    return
                if command == 'USER':
                    reply = b'331 Password required\r\n'
                elif command == 'PASS':
                    reply = b'230 Logged in\r\n'
                elif command == 'TYPE':
                    reply = b'200 Binary type\r\n'
                elif command == 'PASV':
                    listener = socket.socket()
                    listener.settimeout(35)
                    listener.bind(('127.0.0.1', 0))
                    listener.listen()
                    p = listener.getsockname()[1]
                    reply = f'227 Entering Passive Mode (127,0,0,1,{p // 256},{p % 256})\r\n'.encode()
                elif command == 'RETR':
                    assert argument == '/fixture.txt', argument
                    self.wfile.write(b'150 Opening binary connection\r\n')
                    connection, _ = listener.accept()
                    connection.settimeout(35)
                    if self.server.mode == 'data-timeout':
                        self.server.trace.append({'event': 'data-peer-eof', 'data': connection.recv(1).hex()})
                        return
                    if self.server.mode == 'data-disconnect':
                        connection.sendall(BINARY_CHUNK[:1024])
                        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                        connection.close()
                        connection = None
                        self.server.trace.append({'event': 'data-reset-after-bytes', 'bytes': 1024})
                        return
                    remaining = FTP_LIMIT + (1 if self.server.mode == 'over-limit' else 0)
                    sent = 0
                    while remaining:
                        chunk = BINARY_CHUNK[:min(remaining, len(BINARY_CHUNK))]
                        connection.sendall(chunk)
                        remaining -= len(chunk)
                        sent += len(chunk)
                    self.server.trace.append({'event': 'data-sent', 'bytes': sent})
                    connection.close()
                    connection = None
                    reply = b'226 Transfer complete\r\n'
                elif command == 'QUIT':
                    self.wfile.write(b'221 Goodbye\r\n')
                    return
                else:
                    raise AssertionError(command)
                self.wfile.write(reply)
        except (ConnectionResetError, BrokenPipeError) as error:
            self.server.trace.append({'event': 'peer-disconnected', 'error': type(error).__name__})
        finally:
            if connection is not None:
                connection.close()
            if listener is not None:
                listener.close()
            self.server.finished.set()


class EdgeRun:
    def __init__(self, storage):
        self.storage = storage
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        self.base = f'http://127.0.0.1:{port}'
        env = {k: v for k, v in os.environ.items() if not k.startswith('OMNI_')}
        self.process = subprocess.Popen(
            [str(BINARY), '--port', str(port), '--storage', str(storage), '--token', TOKEN, '--enable-ftp', '--allow-private-ftp'],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.results = []
        for _ in range(100):
            try:
                if self.request('GET', '/healthz')['status'] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.02)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=5)

    def request(self, method, path, data=None, binary=False):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        headers = {'Authorization': f'Bearer {TOKEN}'}
        if data is not None:
            headers['Content-Type'] = 'application/json'
            if not isinstance(data, bytes):
                data = encode(data)
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        start = time.monotonic()
        try:
            res = opener.open(req, timeout=50)
        except urllib.error.HTTPError as err:
            res = err
        with res:
            if binary and res.status == 200:
                digest = hashlib.sha256()
                length = 0
                while chunk := res.read(MIB):
                    digest.update(chunk)
                    length += len(chunk)
                body = {'bytes': length, 'sha256': digest.hexdigest()}
            else:
                raw = res.read()
                try:
                    body = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    body = raw.decode(errors='replace')
            return {'status': res.status, 'body': body, 'elapsed_seconds': round(time.monotonic() - start, 3)}

    def cleanup_evidence(self):
        books = self.request('GET', '/protocol/v1/books')['body']['items']
        allowed = {'.vault-v2.sqlite', '.vault-v2.sqlite-wal', '.vault-v2.sqlite-shm', '.vault-v2.lock', '.storage-master.key', '.blobs', '.covers', '.trash'}
        unexpected = [p.name for p in self.storage.iterdir() if p.name not in allowed]
        return {'book_records': len(books), 'unexpected_files': sorted(unexpected)}

    def ftp_case(self, mode):
        with FTPServer(mode) as ftp:
            result = self.request('POST', '/admin/api/fetch', {'url': f'ftp://127.0.0.1:{ftp.server_address[1]}/fixture.txt'}, binary=True)
            finished = ftp.finished.wait(timeout=3)
            result['ftp_trace'] = ftp.trace
        safe = finished and self.cleanup_evidence() == {'book_records': 0, 'unexpected_files': []}
        if mode == 'maximum':
            digest = hashlib.sha256()
            for _ in range(100):
                digest.update(BINARY_CHUNK)
            passed = result['status'] == 200 and result['body'] == {'bytes': FTP_LIMIT, 'sha256': digest.hexdigest()}
        elif mode == 'over-limit':
            err = result['body'].get('error', '')
            msg = err.get('message', '') if isinstance(err, dict) else str(err)
            passed = result['status'] == 400 and '100 MiB' in msg
        elif mode.endswith('timeout'):
            passed = result['status'] in {400, 500} and 19 <= result['elapsed_seconds'] <= 27
        else:
            passed = result['status'] in {400, 500} and result['elapsed_seconds'] < 5
        print(json.dumps({'case': f'ftp-{mode}', 'passed': bool(safe and passed)}, ensure_ascii=False))
        return bool(safe and passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--skip-timeouts', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='omnivault-v2-edges-') as directory:
        run = EdgeRun(Path(directory))
        try:
            # Unprivileged protocol client token is strictly denied on /protocol/v1/fetch
            denied = run.request('POST', '/protocol/v1/fetch', {'url': 'ftp://127.0.0.1:2121/fixture.txt'})
            ok = denied['status'] == 403
            print(json.dumps({'case': 'ftp-protocol-client-forbidden', 'passed': ok}, ensure_ascii=False))
            ok = ok and all(run.ftp_case(m) for m in ['control-disconnect', 'data-disconnect', 'maximum', 'over-limit'])
            if not args.skip_timeouts:
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    ok = ok and all(pool.map(run.ftp_case, ['control-timeout', 'data-timeout']))
            raise SystemExit(0 if ok else 1)
        finally:
            run.close()


if __name__ == '__main__':
    main()
