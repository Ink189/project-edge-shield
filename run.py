import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path
from cryptography.fernet import Fernet

ROOT=Path(__file__).resolve().parent

def main():
    # Do not mistake an unrelated already-running service for our own instance.
    for port in (8000, 8001, 8002):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(('127.0.0.1', port))
            except OSError as exc:
                raise RuntimeError(
                    f'Порт {port} занят. Остановите предыдущий экземпляр EdgeShield '
                    'или другую программу, использующую этот порт.'
                ) from exc
    # Persist locally so files remain decryptable after restart. Never distribute this file.
    keyfile=ROOT/'.edge_keys'
    if not keyfile.exists():
        fd=os.open(keyfile,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f: f.write(Fernet.generate_key().decode()+'\n'+secrets.token_hex(32)+'\n')
    fernet, hmac=keyfile.read_text().splitlines()
    base=os.environ.copy(); base.pop('EDGE_FERNET_KEY',None); base.pop('EDGE_HMAC_KEY',None)
    authorized=dict(base, EDGE_FERNET_KEY=fernet, EDGE_HMAC_KEY=hmac)
    processes=[]
    try:
        for service,port,env in [('central',8002,authorized),('relay',8001,base),('edge',8000,authorized)]:
            processes.append(subprocess.Popen([sys.executable,'-m','uvicorn','app:'+service,'--host','127.0.0.1','--port',str(port),'--no-access-log'],cwd=ROOT,env=env))
        for port in (8002,8001,8000):
            for _ in range(80):
                if any(p.poll() is not None for p in processes): raise RuntimeError('Не удалось запустить сервисы: проверьте порты 8000–8002.')
                try:
                    with urllib.request.urlopen(f'http://127.0.0.1:{port}/health',timeout=.25): break
                except OSError: time.sleep(.15)
            else: raise RuntimeError('Сервис не ответил')
        print('\nEdgeShield: http://127.0.0.1:8000 — Ctrl+C для остановки\n',flush=True)
        if '--no-browser' not in sys.argv: webbrowser.open('http://127.0.0.1:8000')
        while all(p.poll() is None for p in processes): time.sleep(.5)
    except KeyboardInterrupt: pass
    finally:
        for p in processes:
            if p.poll() is None: p.terminate()
        for p in processes:
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill()

if __name__=='__main__': main()
