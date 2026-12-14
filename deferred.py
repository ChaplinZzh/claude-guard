import asyncio,runpy,time,socket
from unittest.mock import AsyncMock
d=runpy.run_path('Claude Guard.app/Contents/Resources/relay.py')
d['Session'].serve.__globals__['note']=lambda _:None
async def case(kind):
 s=d['Session'](['a','b'])
 s.proc=object()
 s.files=s.stamp()
 if kind=='timeout':s.invalidate('检测超时 · api.ipify.org · curl 28')
 else:s.command('refresh')
 if kind=='expiry':s.wait_until=time.monotonic()+.18
 a,b=socket.socketpair()
 r,w=await asyncio.open_connection(sock=a)
 cr,cw=await asyncio.open_connection(sock=b)
 task=asyncio.create_task(s.serve(r,w))
 cw.write(b'CONNECT api.ipify.org:443 HTTP/1.1\r\n\r\n')
 await cw.drain()
 await asyncio.sleep(.09)
 assert not task.done() and len(s.pending)==1 and s.gate.locked
 if kind=='expiry':await asyncio.sleep(.2)
 elif kind=='disconnect':cw.close();await cw.wait_closed();await asyncio.sleep(.08)
 elif kind=='mismatch':s.invalidate('出口与基准不符')
 elif kind in ('pause','sleep','network'):s.command(kind)
 g=d['Gate']()
 g.handle=AsyncMock()
 for _ in range(3):g.passed()
 s.gate=g
 await asyncio.wait_for(task,1)
 assert not s.pending
 assert g.handle.await_count==int(kind in ('refresh','timeout'))
 print(kind,'PASS')
 cw.close();w.close()
async def main():
 for key in ('refresh','timeout','pause','network','sleep','mismatch','expiry','disconnect'):await case(key)
asyncio.run(main())
