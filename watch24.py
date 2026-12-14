"""Read-only 24h observations. No addresses, DNS names, browser content or user IDs saved."""
import subprocess,ctypes,struct,os,time,json,sys,collections,datetime
from pathlib import Path
os.umask(0o077)
events=Path.home()/'Library/Logs/ClaudeGuard/events.log'
lib=ctypes.CDLL('/usr/lib/libproc.dylib')
info=(ctypes.c_uint32*2)()
ctypes.CDLL(None).mach_timebase_info(ctypes.byref(info))
factor=info[0]/info[1]/1e9
def stamp(t):return datetime.datetime.fromtimestamp(t).astimezone().isoformat(timespec='seconds')
def snapshot():
 r=subprocess.run(['lsof','-nP','-R','-a','-c','Claude','-c','firefox','-c','plugin-contain','-c','Python','-i','-FpcRfnPt'],capture_output=True,text=True,timeout=6)
 if r.stderr or r.returncode not in (0,1):raise RuntimeError('lsof')
 c=collections.Counter(); pid=par=cmd=proto=''
 ids=[]
 for row in r.stdout.splitlines():
  k,v=row[:1],row[1:]
  if k=='p':pid=v
  elif k=='R':par=v
  elif k=='c':cmd=v
  elif k=='f':proto=''
  elif k=='P':proto=v
  elif k=='n':
   if cmd.startswith('Python') and v=='127.0.0.1:18443' and proto=='TCP':ids=[int(pid),int(par)]
   if not cmd.startswith(('Claude','firefox','plugin-contain')):continue
   if '->' not in v:
    if proto=='UDP':c['udp_unconnected']+=1
    continue
   peer=v.split('->',1)[1]
   if peer=='127.0.0.1:18443' and proto=='TCP':c['claude' if cmd.startswith('Claude') else 'firefox']+=1
   else:c['unexpected']+=1
   if peer.rsplit(':',1)[-1] in ('53','853','5353'):c['dns_port']+=1
 c['listening']=int(bool(ids))
 return dict(c),ids
def stats(ids):
 rss=cpu=0
 for i in ids:
  b=ctypes.create_string_buffer(96)
  if lib.proc_pidinfo(i,4,0,b,96)!=96:return None
  _,mem,u,s=struct.unpack_from('4Q',b.raw)
  rss+=mem;cpu+=u+s
 return rss/1048576,cpu*factor
def history(start):
 out=collections.Counter();t=None;dur=[]
 for l in events.read_text().splitlines():
  try:a=datetime.datetime.fromisoformat(l.split()[0]).timestamp()
  except (ValueError,IndexError):continue
  if a<start:continue
  if '暂停 ·' in l:
   if t is None:t=a;out['stops']+=1
   if '检测超时' in l:out['timeouts']+=1
   if '出口与基准不符' in l or '出口地区不符' in l:out['mismatch']+=1
  elif '转发开启' in l:
   if t is not None:dur.append(a-t)
   t=None
  elif '已结束转发' in l:t=None;out['ended']+=1
 return dict(out,recovered=len(dur),longest_recovery_s=max(dur,default=0),pending=t is not None)
def run():
 start=time.time();end=start+86400
 folder=Path(__file__).resolve().parent.parent/('observe-'+time.strftime('%Y%m%d-%H%M%S'))
 folder.mkdir()
 print(folder,flush=True)
 sums=collections.Counter();prev=None;last=start;peak=0;cpumax=0
 while True:
  now=time.time()
  if now-last>35:sums['gap_s']+=round(now-last)
  last=now
  row={'at':stamp(now)}
  try:
   data,ids=snapshot();row.update(data)
   sums['samples']+=1
   for k,v in data.items():sums[k+'_samples']+=int(v>0)
   if ids:
    val=stats(ids)
    if val:
     rss,cpu=val
     peak=max(peak,rss);row['rss_mb']=round(rss,1)
     if prev and prev[0]==ids and 0<now-prev[1]<35:
      row['cpu_pct']=round(100*(cpu-prev[2])/(now-prev[1]),2)
      cpumax=max(cpumax,row['cpu_pct'])
     prev=ids,now,cpu
  except Exception as e:sums['errors']+=1;row['error']=type(e).__name__
  with (folder/'samples.jsonl').open('a') as f:print(json.dumps(row),file=f)
  result=dict(start=stamp(start),until=stamp(end),last=stamp(now),finished=now>=end,summary=dict(sums),peak_guard_mb=round(peak,1),peak_guard_cpu_pct=cpumax)
  try:result['events']=history(start)
  except Exception as e:result['event_error']=type(e).__name__
  tmp=folder/'status.tmp';tmp.write_text(json.dumps(result,indent=2));tmp.replace(folder/'status.json')
  if now>=end:break
  time.sleep(max(0,min(end,now+15)-time.time()))
if __name__=='__main__':run()
