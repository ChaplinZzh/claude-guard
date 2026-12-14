import asyncio,runpy,time,socket
from unittest.mock import patch
d=runpy.run_path('Claude Guard.app/Contents/Resources/relay.py')
G=d['Session'].verify.__globals__
class P:
 def poll(self):return None
async def mock(r,w):
 try:
  await r.readuntil(b'\r\n\r\n')
  w.write(b'HTTP/1.1 200 OK\r\n\r\n')
  while True:
   s=await r.read(255)
   if not s:break
   w.write(s)
   await w.drain()
 except (asyncio.IncompleteReadError,OSError):pass
 finally:w.close()
connect=asyncio.open_connection
class Pair:
 def __init__(self,handler):
  self.handler=handler
  self.tasks=[]
  self.closed=False
 def close(self):self.closed=True
 async def __aenter__(self):return self
 async def __aexit__(self,*args):
  self.close()
  for t in self.tasks:t.cancel()
  await asyncio.gather(*self.tasks,return_exceptions=True)
 async def open(self):
  if self.closed:raise ConnectionRefusedError()
  a,b=socket.socketpair()
  r,w=await connect(sock=a)
  self.tasks.append(asyncio.create_task(self.handler(r,w)))
  return await connect(sock=b)
async def main(kind):
 upstream=Pair(mock)
 s=d['Session'](['a','a']);s.files=s.stamp()
 g=s.gate=d['Gate'](upstream)
 g.guard=s.ready
 server=Pair(s.serve)
 async with upstream,server:
  addr=('localhost',server)
  async def client(allow=False):
   r,w=await asyncio.open_connection(*addr)
   w.write(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
   if allow:
    assert b'200 OK' not in await r.readuntil(b'\r\n\r\n')
    w.write(b'abc')
    assert await r.readexactly(3)==b'abc'
    return r,w
   try:assert not await r.read(30)
   except OSError:pass
   w.close()
  g.passed();g.passed();await client()
  g.passed();r,w=await client(True)
  async def attempt(i=0):
   def probe(n):
    if kind=='timeout':raise TimeoutError()
    return 'x' if n==kind else 'a'
   with patch.dict(G,probe=probe,local=lambda:None,note=lambda m:None,INTERVAL=.1):
    if kind=='port':upstream.close()
    elif kind=='expiry':g.deadline=time.time()-.01
    elif kind=='beat':s.beat-=5
    elif kind=='stamp':s.files=()
    elif isinstance(kind,str) and kind!='timeout':s.command(kind)
    s.proc=P()
    tasks=[asyncio.create_task(s.monitor()),asyncio.create_task(s.cycle(''))]
    try:
     try:assert await r.read(1)==b''
     except OSError:pass
     assert g.locked
     for i in range(3):g.passed()
     await client()
     assert g.accepted==1 and not g.valid()
     if kind=='pause':
      s.command('wake');s.command('network');assert not s.ready()
      s.command('resume');assert s.ready() and not g.valid()
     if kind=='sleep':
      assert not s.ready()
      s.command('wake');assert not g.valid()
     print(kind,'PASS')
    finally:
     w.close()
     for t in tasks:t.cancel()
     await asyncio.gather(*tasks,return_exceptions=True)
  await attempt()
for t in (0,1,2,'timeout','port','expiry','beat','sleep','network','pause','stamp'):
 with patch.object(asyncio,'open_connection',lambda host,pair: pair.open()):
  asyncio.run(asyncio.wait_for(main(t),3))
o=d['readplist'](d['RULES'])['$objects']
import plistlib
for x in o[:]:
 if isinstance(x,dict) and 'action' in x and 'Claude.app/' in str(d['resolve'](o,x['path'])) and d['resolve'](o,x['action'])==1:
  x['endpointPort']=plistlib.UID(len(o))
  o.append('18443')
d['rules'](o)
for r in o:
 if isinstance(r,dict) and 'action' in r and d['resolve'](o,r['path'])==d['APP'] and d['resolve'](o,r['action'])==0:
  r["isDisabled"]=plistlib.UID(len(o));o.append(True);break
try:d['rules'](o)
except RuntimeError:print('missing rule PASS')
else:raise AssertionError()
