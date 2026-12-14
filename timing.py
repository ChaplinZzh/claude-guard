import asyncio,runpy,threading,time
from unittest.mock import patch
d=runpy.run_path('Claude Guard.app/Contents/Resources/relay.py')
G=d['verify'].__globals__
release=threading.Event()
def mixed(i):
 if i==0:release.wait(4)
 return 'bad' if i==2 else 'a'
with patch.dict(G,probe=mixed):
 t=time.monotonic()
 try:d['verify'](['a','a'])
 except ValueError as e:assert 'api6' in str(e)
 else:raise AssertionError()
 finally:release.set()
 assert time.monotonic()-t<1
 print('early lock PASS')
async def test():
 s=d['Session'](['a','a'])
 s.gate=d['Gate']()
 for _ in range(3):s.gate.passed()
 times=[]
 def fail(*a):raise ValueError('检测超时 · api.ipify.org · curl 28')
 async def retry():
  assert s.gate.locked and not s.gate.valid()
  times.append(time.monotonic()-start)
  if len(times)==2:raise asyncio.CancelledError()
  fail()
 s.verify=retry
 with patch.dict(G,check=fail,note=lambda m:None):
  start=time.monotonic()
  try:await asyncio.wait_for(s.cycle(''),6)
  except asyncio.CancelledError:pass
  assert times[0]<1 and times[1]-times[0]>=2.99
  print('locked retries PASS',times)
asyncio.run(test())
