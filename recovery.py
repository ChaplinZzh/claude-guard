import asyncio,runpy,subprocess
d=runpy.run_path('Claude Guard.app/Contents/Resources/relay.py')
class Existing:
 def poll(self):return None
async def trial():
 b=(d['ROOT']/'baseline').read_text().split()
 s=d['Session'](b)
 s.proc=Existing()
 async def tick():
  while True:
   s.command('beat')
   await asyncio.sleep(.5)
 server=await asyncio.start_server(s.serve,'127.0.0.1',0)
 async with server:
  addr='http://127.0.0.1:'+str(server.sockets[0].getsockname()[1])
  workers=[asyncio.create_task(x) for x in (tick(),s.monitor(),s.cycle(addr))]
  async def validate():
   while not s.gate.valid():await asyncio.sleep(.1)
   p=await asyncio.to_thread(subprocess.run,['curl','-q','-fsS','--max-time','5','--noproxy','','-x',addr,'https://api.ipify.org'],capture_output=True)
   assert not p.returncode and d['hashlib'].sha256(b'ip='+p.stdout.strip()+b'\n').hexdigest()==b[0]
  try:
   await validate()
   old=s.gate
   s.command('network')
   assert not old.valid()
   p=await asyncio.to_thread(subprocess.run,['curl','-q','-fsS','--max-time','3','--noproxy','','-x',addr,'https://api.ipify.org'],capture_output=True)
   assert p.returncode and not p.stdout
   print('blocked PASS')
   await validate()
   assert old.locked and old is not s.gate
   print('auto recovery PASS')
  finally:
   s.gate.stop()
   for t in workers:t.cancel()
   await asyncio.gather(*workers,return_exceptions=True)
d['Session'].verify.__globals__['note']=lambda m:None
asyncio.run(asyncio.wait_for(trial(),75))
