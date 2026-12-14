import runpy,asyncio,contextlib,io,unittest.mock as mock
d=runpy.run_path('Claude Guard.app/Contents/Resources/relay.py')
g=d['Session'].browser_monitor.__globals__
async def trial(pid,count,active=True):
 s=d['Session'](['a','b'])
 if active:
  s.gate=d['Gate']()
  for _ in range(3):s.gate.passed()
 output=io.StringIO()
 with mock.patch.dict(g,profile_pid=lambda:pid,browser_connections=lambda _:count),contextlib.redirect_stdout(output):
  t=asyncio.create_task(s.browser_monitor())
  for _ in range(50):
   await asyncio.sleep(.01)
   if output.getvalue():break
  t.cancel()
  await asyncio.gather(t,return_exceptions=True)
 return output.getvalue()
async def test():
 assert '已打开' in await trial(123,3)
 assert '无活动连接' in await trial(123,0)
 assert '转发暂停' in await trial(123,0,False)
 assert '未运行' in await trial(None,None)
 print('independent Firefox, idle, pause, absence PASS')
 pid=d['profile_pid']()
 if pid:
  s=d['Session'](['a','b'])
  s.proc=mock.Mock()
  s.proc.poll.return_value=None
  s.files=s.stamp()
  s.addr='http://127.0.0.1:18443'
  s.gate=d['Gate']()
  for _ in range(3):s.gate.passed()
  out=io.StringIO()
  with contextlib.redirect_stdout(out):await s.open_mail(s.version)
  assert out.getvalue().strip()=='FOCUS '+str(pid),out.getvalue()
  print('live profile reattach without launching a second Firefox PASS')
asyncio.run(test())
