import base64
import hashlib
import json
import os
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from cryptography.fernet import InvalidToken
from crypto_module import EdgeSecurityModule

ROOT = Path(__file__).resolve().parent
LIMIT = 2 * 1024 * 1024
edge = FastAPI(title='EdgeShield local agent')
relay = FastAPI(title='EdgeShield controlled observer')
central = FastAPI(title='EdgeShield receiver')
edge.mount('/static', StaticFiles(directory=ROOT/'static'), name='static')

def module():
    return EdgeSecurityModule(os.environ['EDGE_FERNET_KEY'].encode(), bytes.fromhex(os.environ['EDGE_HMAC_KEY']))

def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')

def post_bytes(url, data):
    req = urllib.request.Request(url, data=data, headers={'Content-Type':'application/json'}, method='POST')
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.load(response)

def b64(data):
    return base64.b64encode(data).decode()

def unb64(value):
    try:
        if len(value) > 4 * LIMIT: raise ValueError()
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise HTTPException(400, 'Некорректные данные Base64 или превышен лимит')

def preview(wire):
    out = dict(wire)
    for key in ('content_b64','encrypted_file'):
        if key in out and len(out[key]) > 180:
            out[key] = out[key][:180] + '… (предпросмотр)'
    return out

class SendBody(BaseModel):
    protected: bool = True
    mode: str = 'packet'
    device: str = 'CAM-01'
    filename: str = ''
    content_b64: str = ''

class DecryptBody(BaseModel):
    content_b64: str

@edge.get('/')
def index():
    return FileResponse(ROOT/'static'/'index.html')

@edge.get('/health')
@relay.get('/health')
@central.get('/health')
def health():
    return {'ok': True}

@edge.post('/api/send')
def send(body: SendBody):
    if body.mode not in ('packet','file') or body.device not in ('CAM-01','CAM-02','IOT-03'):
        raise HTTPException(400,'Неизвестный режим или устройство')
    m = module()
    token = None
    if body.mode == 'packet':
        raw = {'packet_id':uuid.uuid4().hex[:10], 'device_id':body.device, 'timestamp':datetime.now(timezone.utc).isoformat(timespec='seconds'), 'car_number':'DEMO123', 'owner_iin':'000000000001', 'owner_phone':'+70001234567', 'location':{'lat':52.2873,'lon':76.9671}}
        original = {'mode':'packet','protected':False, 'data':raw}
        start = time.perf_counter_ns()
        wire = {'mode':'packet','protected':body.protected,'data':m.protect_packet(raw) if body.protected else raw}
        elapsed = (time.perf_counter_ns()-start)/1e6
        source = original
    else:
        content = unb64(body.content_b64)
        if len(content)>LIMIT: raise HTTPException(413,'Максимальный размер файла — 2 МиБ')
        name = Path(body.filename.replace('\\','/')).name[:200] or 'file'
        original = {'mode':'file','protected':False,'filename':name,'content_b64':b64(content)}
        start = time.perf_counter_ns()
        if body.protected:
            # Filename is inside encrypted envelope, not exposed to observer.
            envelope = encode({'filename':name,'content_b64':b64(content)})
            token = m.encrypt_file(envelope)
            wire = {'mode':'file','protected':True,'encrypted_file':token.decode()}
        else:
            wire = original
        elapsed = (time.perf_counter_ns()-start)/1e6
        source = original
    payload = encode(wire)
    t = time.perf_counter_ns()
    try:
        observed = post_bytes('http://127.0.0.1:8001/observe',payload)
    except Exception as exc:
        raise HTTPException(503,'Наблюдатель или сервер недоступен. Запустите run.py.') from exc
    network_ms = (time.perf_counter_ns()-t)/1e6
    return {'source':preview(source),'wire':preview(wire),'observer':observed['observer'],'receiver':observed['receiver'], 'metrics':{'raw_bytes':len(encode(original)), 'wire_bytes':len(payload),'processing_ms':round(elapsed,4),'transport_ms':round(network_ms,3)},'download_token':token.decode() if token else None}

@relay.post('/observe')
async def observe(request: Request):
    payload = await request.body()
    if len(payload)>4*LIMIT: raise HTTPException(413,'Пакет слишком велик')
    wire = json.loads(payload)
    # Explicit, controlled relay. Captures the application payload it actually receives.
    receiver = post_bytes('http://127.0.0.1:8002/receive', payload)
    return {'observer':{'payload':preview(wire),'bytes':len(payload),'sha256':hashlib.sha256(payload).hexdigest()},'receiver':receiver}

@central.post('/receive')
async def receive(request: Request):
    payload = await request.body()
    if len(payload)>4*LIMIT: raise HTTPException(413,'Пакет слишком велик')
    wire = json.loads(payload)
    m = module()
    result = {'received':True,'bytes':len(payload),'sha256':hashlib.sha256(payload).hexdigest(),'protected':wire['protected']}
    try:
        if wire['mode']=='packet':
            data=wire['data']
            result['data'] = json.loads(m.decrypt_file(data['encrypted_payload'].encode())) if wire['protected'] else {'location':data['location']}
            result['note']='Идентификаторы HMAC и маска не расшифровываются.' if wire['protected'] else 'Получены открытые данные.'
        elif wire['mode']=='file':
            data = json.loads(m.decrypt_file(wire['encrypted_file'].encode())) if wire['protected'] else wire
            content=unb64(data['content_b64'])
            result.update(filename=data['filename'], file_bytes=len(content), file_sha256=hashlib.sha256(content).hexdigest(), note='Целостность Fernet проверена.' if wire['protected'] else 'Файл получен без криптографической защиты.')
    except (InvalidToken, ValueError, KeyError):
        raise HTTPException(400,'Проверка или расшифровка не пройдена')
    return result

@edge.post('/api/decrypt')
def decrypt(body: DecryptBody):
    try:
        envelope = json.loads(module().decrypt_file(unb64(body.content_b64)))
        data = unb64(envelope['content_b64'])
        return {'filename':Path(envelope['filename']).name,'content_b64':b64(data),'sha256':hashlib.sha256(data).hexdigest()}
    except (InvalidToken, ValueError, KeyError):
        raise HTTPException(400,'Неверный ключ, повреждённый или неподходящий файл')
