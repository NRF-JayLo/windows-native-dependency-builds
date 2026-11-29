"""Deterministic synthetic RAR4 volume test; no evidence or filesystem extraction."""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
import _archive_reader_probe as native
library=str(Path(sys.argv[2]).resolve())
checks={}
payload=b'TRAC synthetic native volume test.\n'*120
name=b'split.txt'

def block(kind,flags,body):
    data=struct.pack('<BHH',kind,flags,7+len(body))+body
    return struct.pack('<H',zlib.crc32(data)&65535)+data

def volume(first,chunk):
    return (b'Rar!\x1a\x07\0'+block(0x73,0x11|(0x100 if first else 0),b'\0'*6)
            +block(0x74,0x8000|(2 if first else 1),struct.pack('<IIBIIBBHI',len(chunk),len(payload),3,zlib.crc32(chunk if first else payload),0x50210000,20,0x30,len(name),0o100644)+name)
            +chunk+block(0x7b,0x4000|(1 if first else 0),b''))

parts=(volume(True,payload[:2000]),volume(False,payload[2000:]))
assert tuple(map(len,parts))==(2068,2268)
assert [hashlib.sha256(p).hexdigest() for p in parts]==['8fc61c69ef929130275ab0270d9b8456653c768e4933398e654b9f13e639079a','cb4e23df1bb5e37711228f2773d04a73283829fafb710e8570ac54cefd5c4e1a']
checks['fixture-pins']=True

def read(items=parts,output=8192,input_budget=524288,override=None,lengths=None,total=None,fmt='rar4'):
    requests=[]
    if lengths is None: lengths=tuple(map(len,items))
    if total is None: total=sum(lengths)
    def source(index,offset,count):
        assert 0<=index<len(items) and 0<=offset<len(items[index]) and 0<count<=4096 and offset+count<=len(items[index])
        requests.append((index,offset,count))
        return items[index][offset:offset+count] if override is None else override(index,offset,count)
    result=native.read_archive(library,source,fmt,total,output,input_budget,lengths)
    assert result['sourceBytes']==sum(n for _,_,n in requests) and result['reads']==len(requests)
    return result,requests

def reject(label,operation,exception=ValueError,message=None):
    try: operation()
    except exception as exc:
        if message is not None: assert message in str(exc),(label,str(exc))
        checks[label]=True
    else: raise AssertionError(label+' unexpectedly accepted')

report,requests=read()
assert report['members']==[('split.txt',payload)] and report['expandedBytes']==len(payload)
checks['member-content']=True
assert {i for i,_,_ in requests}=={0,1}
checks['separate-volume-callbacks']=True
reject('missing-volume',lambda:read(parts[:1]))
reject('extra-volume',lambda:read(parts+(parts[1],)))
reject('reversed-volumes',lambda:read(parts[::-1]))
reject('duplicate-volume',lambda:read((parts[0],parts[0])))
reject('truncated-volume',lambda:read((parts[0],parts[1][:-100])))
reject('invalid-second-volume',lambda:read((parts[0],b'x'*len(parts[1]))))
reject('aggregate-input-budget',lambda:read(input_budget=len(parts[0])+len(parts[1])-1),message='source read budget exceeded')
reject('aggregate-output-budget',lambda:read(output=len(payload)-1),message='member output budget exceeded')
reject('second-volume-short-read',lambda:read(override=lambda i,o,n:parts[i][o:o+n-(i==1)]),message='short or non-bytes read')
def callback_failure(i,o,n):
    if i==1: raise LookupError('second volume refused')
    return parts[i][o:o+n]
reject('second-volume-callback-error',lambda:read(override=callback_failure),LookupError,'second volume refused')
reject('length-total-mismatch',lambda:read(total=sum(map(len,parts))+1))
reject('unsupported-multivolume-format',lambda:read(fmt='7z'))
print(json.dumps({'library':report['library'],'checks':checks,'passed':len(checks),'memberBytes':len(payload),'memberSHA256':hashlib.sha256(payload).hexdigest(),'volumeLengths':list(map(len,parts)),'sourceBytes':report['sourceBytes'],'reads':report['reads'],'requests':requests,'lpacTested':False},indent=2))
