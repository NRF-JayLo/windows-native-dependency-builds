"""Synthetic-only streaming callback acceptance; not LPAC or trusted host acceptance."""
import base64
import hashlib
import io
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import _archive_reader_probe as native
library = str(Path(sys.argv[2]).resolve())
checks = []
reports = []

def sha(data):
    return hashlib.sha256(data).hexdigest()

def make_zip(entries, method=zipfile.ZIP_DEFLATED):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=method) as z:
        for name, data in entries:
            z.writestr(name, data)
    return output.getvalue()

class Sink:
    def __init__(self):
        self.active = None
        self.members = []
        self.chunks = 0
        self.max_chunk = 0
    def __call__(self, event, value):
        if event == 'begin':
            assert self.active is None and isinstance(value, str)
            self.active = (value, 0, hashlib.sha256())
        elif event == 'data':
            assert self.active is not None and type(value) is bytes and 0 < len(value) <= 1024
            name, size, digest = self.active
            digest.update(value)
            self.active = (name, size + len(value), digest)
            self.chunks += 1
            self.max_chunk = max(self.max_chunk, len(value))
        elif event == 'end':
            assert self.active is not None and value is None
            name, size, digest = self.active
            self.members.append((name, size, digest.hexdigest()))
            self.active = None
        else:
            raise AssertionError('unknown event')


def stream(blob, fmt='zip', sink=None, output=16384, input_budget=524288, override=None):
    parts = blob if isinstance(blob, tuple) else (blob,)
    multi = isinstance(blob, tuple)
    requests = []
    def source(*args):
        index, offset, count = args if multi else (0, *args)
        assert 0 <= index < len(parts) and 0 <= offset < len(parts[index])
        assert 0 < count <= 4096 and offset+count <= len(parts[index])
        requests.append((index, offset, count))
        if override is not None:
            return override(index, offset, count)
        return parts[index][offset:offset+count]
    if sink is None:
        sink = Sink()
    args = (library, source, fmt, sum(map(len,parts)), output, input_budget, sink)
    result = native.stream_archive(*args, tuple(map(len,parts))) if multi else native.stream_archive(*args)
    assert 'members' not in result, 'stream API returned retained member bodies'
    assert result['sourceBytes'] == sum(n for _,_,n in requests)
    assert result['reads'] == len(requests)
    return result, sink, requests


def positive(label, blob, fmt, expected):
    result, sink, requests = stream(blob, fmt)
    assert sink.active is None and sink.members == expected, (label, sink.members)
    assert result['memberCount'] == len(expected)
    assert result['expandedBytes'] == sum(x[1] for x in expected)
    checks.append(label)
    reports.append(dict(profile=label, library=result['library'], members=sink.members,
                        maxChunk=sink.max_chunk, chunks=sink.chunks, sourceBytes=result['sourceBytes']))
    return result, sink, requests


def reject(label, operation, exc=ValueError, message=None):
    try:
        operation()
    except exc as e:
        if message is not None:
            assert message in str(e), (label, str(e))
    else:
        raise AssertionError(label + ' unexpectedly accepted')
    checks.append(label)

entries = [('first.bin', b'A'*4096), ('second.bin', b'B'*4096), ('empty.bin', b'')]
expected = [(n,len(b),sha(b)) for n,b in entries]
blob = make_zip(entries)
_, sink, _ = positive('zip-deflate-exact-boundary-and-empty', blob, 'zip', expected)
assert sink.chunks == 8 and sink.max_chunk == 1024
positive('zip-stored', make_zip(entries,zipfile.ZIP_STORED), 'zip', expected)

# Reuse the exact previously accepted, hash-pinned synthetic archive fixtures.
FIXTURES = [('solid7z', '7z', 'N3q8ryccAATFmY/AMQAAAAAAAABdAAAAAAAAAH73/ETgAJgAKV0AKhSEJH20z17IlbFIGyKQBW6vSQ+SuAL/5h6cLD5EXdVCzfoHi62EDAAAAQQGAAEJMQAHCwEAASEhAQgMgJkKASdiqlAACA0CCUsKAckW75H0M7bRAAAFAhErAGYAaQByAHMAdAAuAHQAeAB0AAAAcwBlAGMAbwBuAGQALgB0AHgAdAAAAAAA', '4cb7097ebd28b334152af3e594db5de65e203de4607a3d96eab5c93542e1d090', [('first.txt', 75, 'b7761a8d3ba1255d24abc4b97bfd8a5e57007eabc5ff19ab86936f6ade37fb35'), ('second.txt', 78, 'e7b6965b04dd3324b11628c097352fbc489707b7f4afb16a2f5d4ec5f276eb11')]), ('compressed-rar5', 'rar5', 'UmFyIRoHAQDz4YLrCwEFBwAGAQGAgIAAicZf2iYCAwvpAgSwCaSDAs1wynyABQEIdGVzdC5iaW4KAxOLV6xb+BitHsr0ZQEnZWBUH1V2Xb+UknHJz2WWWQxw2WWTGMWSE4ZCSSThkJCSSSQk45JJIQhJJCEJJJCSSEISEs21b3t9Mw6AfR0Drj+eup/3Qf732vfdea86X+gAQAEAyCCfn49vX08vHv7uzr6uno5+Xk4+Lh4N/d3NrZ19bV1NPS0M/NzMrJyMfGxcTDwb+9vLu5uLe2tbSzsrGvrq2rqqmnpaSjoqGgn52cm5mXlpSTSyUjIR6FAfjoyKiYc6cNmoaEgoB+fHt6eHZ0c3Jxb21raWdlY2FfXVtZV1VTITf1/I/QJT6JTn+ESXRYowZ5YXajgppimUF+ZC0XadRjLDOMCoR/+glMZpCl9lUKxWVguLAZFoNy4HdeEGwA8xBIyCeZhWNAumoZbYN5uHg4Bgcg+uYROgpnYYDwNt6Hu9h1fQjfxYQI0YMecKHk0Jg2L44OY6HCIEqeGFFjtjQ/nxUIBsIQ0IhNIxnJAvJQAdd1ZRAwUEAA==', '68f9d7e2662cd5bc5607ba9c6bf1edbf121cf3b08011a7d8643091791750a7c8', [('test.bin', 1200, '588870a2dade35c2650fbb7898c9a9c7f21fce7c281198604e8d0c9737f2c375')]), ('compressed-rar4', 'rar4', 'UmFyIRoHAM+QcwAADQAAAAAAAADxTXQgkDIAHgAAABQAAAADQqLIvmN32j4dMwgApIEAAHRlc3QudHh0gMxjd9o+wKjtPggAyP6M96F4d7dZorgxB/xLlf/CKKfM80rbiD3moMQ9ewBABwA=', 'c225a367af7d62d0135d4060e76f05842e0157748f367b75c9393266d0f792a0', [('test.txt', 20, '5a5f16e01faf8adf92eb4499a2d3e93010c4b41dbb7f698f4a8466d9f58e6dd2')])]
for label, fmt, b64, digest, expected_members in FIXTURES:
    payload = base64.b64decode(b64, validate=True)
    assert sha(payload) == digest
    positive(label, payload, fmt, expected_members)

# Exact two-volume stored RAR4 fixture from the previous candidate.
payload = b'TRAC synthetic native volume test.\n'*120
name = b'split.txt'
def block(kind,flags,body):
    data=struct.pack('<BHH',kind,flags,7+len(body))+body
    return struct.pack('<H',zlib.crc32(data)&65535)+data
def volume(first,chunk):
    return (b'Rar!\x1a\x07\0'+block(0x73,0x11|(0x100 if first else 0),b'\0'*6)
            +block(0x74,0x8000|(2 if first else 1),struct.pack('<IIBIIBBHI',len(chunk),len(payload),3,zlib.crc32(chunk if first else payload),0x50210000,20,0x30,len(name),0o100644)+name)
            +chunk+block(0x7b,0x4000|(1 if first else 0),b''))
parts=(volume(True,payload[:2000]),volume(False,payload[2000:]))
assert tuple(map(len,parts))==(2068,2268)
assert [sha(p) for p in parts]==['8fc61c69ef929130275ab0270d9b8456653c768e4933398e654b9f13e639079a','cb4e23df1bb5e37711228f2773d04a73283829fafb710e8570ac54cefd5c4e1a']
_, sink, requests = positive('rar4-two-volume-stored', parts, 'rar4', [('split.txt',len(payload),sha(payload))])
assert {i for i,_,_ in requests} == {0,1} and sink.chunks >= 5

reject('native-output-budget', lambda: stream(blob, output=8191), message='member output budget exceeded')
reject('native-member-ceiling', lambda: stream(make_zip([('large.bin',b'X'*8193)])))
reject('native-input-budget', lambda: stream(blob, input_budget=1))
reject('source-short-read', lambda: stream(blob, override=lambda i,o,n: blob[o:o+n-1]))
reject('noncallable-sink', lambda: stream(blob, sink=42))
reject('non-none-sink-ack', lambda: stream(blob, sink=lambda e,v: False), message='output sink must return None')
for event in ('begin','data','end'):
    seen=[]
    def bad(e,v):
        seen.append(e)
        if e==event:
            raise LookupError('synthetic sink rejected '+e)
    reject('sink-exception-'+event, lambda: stream(blob, sink=bad), LookupError, 'synthetic sink rejected '+event)
    assert seen[-1] == event and seen.count(event) == 1
reject('unsafe-name',lambda:stream(make_zip([('../outside.txt',b'X')])))
reject('case-collision',lambda:stream(make_zip([('Name.txt',b'X'),('name.txt',b'Y')])))
reject('multi-short-read',lambda:stream(parts,'rar4',override=lambda i,o,n:parts[i][o:o+n-(i==1)]))
# CRC corruption may occur after partial delivery; never signal successful return.
corrupt=bytearray(make_zip([('sample.txt',b'abcdef')],zipfile.ZIP_STORED))
corrupt[corrupt.index(b'PK\x03\x04')+14] ^= 1
corrupt[corrupt.index(b'PK\x01\x02')+16] ^= 1
reject('crc-rejection',lambda:stream(bytes(corrupt)))
# A failed call cannot poison a new independent archive call.
result,sink,_=stream(blob)
assert sink.members==expected and sink.active is None
checks.append('fresh-call-after-failures')
print(json.dumps(dict(status='PASS',passed=len(checks),checks=checks,library=result['library'],
                      reports=reports,outputChunkLimit=1024,lpacTested=False,
                      trustedExpansionEnforcement=False,approved=False),indent=2))
