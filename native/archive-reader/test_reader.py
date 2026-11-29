"""Synthetic-only hosted smoke; requires explicit, already verified library path."""
import io
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import _archive_reader_probe as native
library = str(Path(sys.argv[2]).resolve())
checks = {}

def archive(entries, method=zipfile.ZIP_DEFLATED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=method) as z:
        for name, data in entries:
            z.writestr(name, data)
    return stream.getvalue()

def read(blob, output=16384, input_budget=524288, callback=None, format='zip'):
    requests = []
    def source(offset, size):
        assert 0 <= offset < len(blob) and 0 < size <= 4096 and offset + size <= len(blob)
        requests.append((offset, size))
        return blob[offset:offset+size] if callback is None else callback(offset, size)
    result = native.read_archive(library, source, format, len(blob), output, input_budget)
    assert result['sourceBytes'] == sum(n for _, n in requests)
    assert result['reads'] == len(requests)
    return result

def reject(name, operation, exception=Exception):
    try:
        operation()
    except exception:
        checks[name] = True
    else:
        raise AssertionError(name + ' unexpectedly accepted')

entries = [('sample.txt', b'public synthetic text '*30), ('empty.bin', b'')]
for method, label in [(zipfile.ZIP_STORED, 'stored'), (zipfile.ZIP_DEFLATED, 'deflate')]:
    blob = archive(entries, method)
    report = read(blob)
    assert report['members'] == entries and report['expandedBytes'] == len(entries[0][1])
    checks[label] = True
blob = archive(entries)
reject('output-budget', lambda: read(blob, output=1))
reject('input-budget', lambda: read(blob, input_budget=1))
reject('short-read', lambda: read(blob, callback=lambda off, n: blob[off:off+n-1]))
reject('wrong-type', lambda: read(blob, callback=lambda off, n: bytearray(blob[off:off+n])))
def callback_error(off, n):
    raise LookupError('synthetic callback failure')
reject('callback-exception', lambda: read(blob, callback=callback_error), LookupError)
reject('unsupported-format', lambda: read(blob, format='auto'))
reject('traversal', lambda: read(archive([('../outside.txt', b'x')])))
reject('case-collision', lambda: read(archive([('Name.txt', b'x'), ('name.txt', b'y')])))
reject('reserved-name', lambda: read(archive([('CON.txt', b'x')])))
reject('member-size', lambda: read(archive([('large.bin', b'x'*8193)])))
reject('member-count', lambda: read(archive([(f'{i}.txt', b'x') for i in range(9)])))
reject('invalid-source', lambda: read(b'not an archive'))
# Force a corrupted member CRC in both local and central records without changing the payload.
corrupt = bytearray(archive([('sample.txt', b'abcdef')], zipfile.ZIP_STORED))
local = corrupt.index(b'PK\x03\x04'); central = corrupt.index(b'PK\x01\x02')
corrupt[local+14] ^= 1; corrupt[central+16] ^= 1
reject('crc', lambda: read(bytes(corrupt)))
print(json.dumps({'library':report['library'],'checks':checks,'passed':len(checks),'lpacTested':False}, indent=2))
