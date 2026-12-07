import json,zlib,lzma,bz2,sys,time,copy
fx=json.load(open('/home/user/nexus-engine/claude-rust/parity/fixtures.json'))
DEFAULT=fx['validateConfig'][0]['config']
claude=open('/home/user/nexus-engine/CLAUDE.md').read()
handoff=open('/home/user/nexus-engine/HANDOFF.md').read()[:9000]
cfg=copy.deepcopy(DEFAULT); cfg['appearance']['theme']='dark'; cfg['chat']['defaultModel']='qwen2.5-7b-instruct'; cfg['setupDone']=True
cfg['modelRoots']=['A:/models','D:/lmstudio/models']; cfg['mcp']['servers']=[{"name":"fs","command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","D:/Github"]}]
routing={"mode":"tiered","backends":["local","conn:openrouter"],"tiers":[{"name":"light","backends":["local"],"escalateBelow":0.6},{"name":"heavy","backends":["conn:openrouter"],"escalateBelow":0}],"maxPasses":3,"lightShare":0.7,"licences":["apache-2.0","mit"],"devOrchestrator":False}
conns=[{"id":"c1","name":"OpenRouter","kind":"openai","url":"https://openrouter.ai/api/v1","keyName":"OPENROUTER_KEY"},{"id":"c2","name":"Home gateway","kind":"p2p","url":"https://gw.example.net","keyName":"P2P_GW_KEY"}]
safe={"childSafety":"locked","gpuOptIn":False,"offlineMode":False,"mediaRules":{"violence":"blur","nsfw":"block"}}
def bundle(instr="",mem=""):
  return {"format":"nexus-settings/1","profile":"redacted","sections":{"desktopConfig":cfg,"routing":routing,"connections":conns,"safeguards":safe,
    "projects":[{"name":"NexusEngine","instructions":instr,"knowledge":[],"repos":["github.com/x/nexus-engine"]}],"memory":([{"path":"MEMORY.md","text":mem}] if mem else [])}}
samples={"S1 config+routing+conns (no text)":bundle(),"S2 +instructions 15KB":bundle(claude),"S3 +instructions+memory":bundle(claude,handoff)}
canon=lambda o:json.dumps(o,separators=(',',':'),sort_keys=True).encode()
def keys(o,acc):
  if isinstance(o,dict):
    for k,v in o.items(): acc.add(k); keys(v,acc)
  elif isinstance(o,list):
    for v in o: keys(v,acc)
  return acc
DICT=canon(DEFAULT)+b''.join(b'"%s":'%k.encode() for k in sorted(keys(bundle(),set())))+b'"https://","nexus-settings/1","redacted","full","conn:","local","apache-2.0","mit"'
def patch(base,new):
  if isinstance(base,dict) and isinstance(new,dict):
    out={}
    for k in new:
      if k not in base: out[k]=new[k]
      elif base[k]!=new[k]: out[k]=patch(base[k],new[k])
    for k in base:
      if k not in new: out[k]=None
    return out
  return new
def zd(b,level=9):
  c=zlib.compressobj(level,zlib.DEFLATED,-15,9,zdict=DICT);return c.compress(b)+c.flush()
def unzd(b):
  d=zlib.decompressobj(-15,zdict=DICT);return d.decompress(b)+d.flush()
def raw(b): c=zlib.compressobj(9,zlib.DEFLATED,-15,9);return c.compress(b)+c.flush()
print("dict bytes",len(DICT))
for name,o in samples.items():
  b=canon(o)
  p=copy.deepcopy(o); p['sections']['desktopConfig']=patch(DEFAULT,cfg); pb=canon(p)
  r={"raw":len(b),"deflate":len(raw(b)),"deflate+dict":len(zd(b)),"xz":len(lzma.compress(b,format=lzma.FORMAT_RAW,filters=[{"id":lzma.FILTER_LZMA2,"preset":9|lzma.PRESET_EXTREME}])),
     "bz2":len(bz2.compress(b,9)),"patch+deflate+dict":len(zd(pb))}
  assert unzd(zd(pb))==pb
  print(name, r)
import pathlib
for name,o in samples.items(): pathlib.Path(name.split()[0]+'.json').write_bytes(canon(o))
# held-out instructions variant: P2P-AI CLAUDE.md, dictionary includes nexus-engine CLAUDE.md template (shipped)
DICT2=(DICT+claude.encode())[-32768:]
other=open('/home/user/P2P-AI/CLAUDE.md').read()
b=canon(bundle(other))
c=zlib.compressobj(9,zlib.DEFLATED,-15,9,zdict=DICT2); z=c.compress(b)+c.flush()
print("S2' P2P-AI instructions, template dict:",len(b),"->",len(z),"(no template:",len(zd(b)),")")
