#!/usr/bin/python3
"""Mac 本地诊断。按需核验出口并转发专用连接，不切换 VPN，不读取浏览数据。"""
import concurrent.futures as futures
import datetime, hashlib, ipaddress, os, pathlib, subprocess, sys, time
from pathlib import Path
os.umask(0o077)
ROOT=Path(__file__).resolve().parent
LOG=Path.home()/'Library/Logs/ClaudeGuard'
PROFILE=Path.home()/'Library/Application Support/Claude-Guard-Firefox'
PROXY='127.0.0.1:1082'
SITES=['www.cloudflare.com/cdn-cgi/trace','api.ipify.org','api6.ipify.org']
def probe(i):
    r=subprocess.run(['/usr/bin/curl','-q','-fsS','--max-time','5','--noproxy','','-x','http://'+PROXY,'https://'+SITES[i]],capture_output=True,text=True,timeout=7)
    if r.returncode:
        reason={28:'检测超时',7:'代理连接失败',35:'TLS 连接失败',22:'检测服务返回错误'}.get(r.returncode,'检测失败')
        raise ValueError('%s · %s · curl %d'%(reason,SITES[i].split('/')[0],r.returncode))
    raw=r.stdout.strip()
    if i==0:
        fields=dict(s.split('=',1) for s in raw.splitlines() if '=' in s)
        if fields.get('loc')!='JP': raise ValueError('出口地区不符')
        raw=fields['ip']
    ip=ipaddress.ip_address(raw)
    if not ip.is_global or ip.version!=(6 if i==2 else 4): raise ValueError('地址类型不符')
    data=ip.packed if i==2 else ('ip='+str(ip)+'\n').encode()
    return hashlib.sha256(data).hexdigest()
def verify(expected):
    pool=futures.ThreadPoolExecutor(3)
    try:
        pending={pool.submit(probe,i):i for i in range(3)}
        for f in futures.as_completed(pending):
            i=pending[f]
            if f.result()!=expected[int(i==2)]:
                raise ValueError('出口与基准不符 · '+SITES[i].split('/')[0])
    finally:
        # Outstanding bounded probes cannot update the gate or later rounds.
        pool.shutdown(wait=False,cancel_futures=True)
def snapshot():
    p=subprocess.run(['/usr/sbin/lsof','-nP','-a','-c','Claude','-c','MacPacket','-i'],capture_output=True,text=True,timeout=6)
    if p.returncode or p.stderr:raise RuntimeError('无法完整读取相关连接')
    rows=p.stdout.splitlines()
    up=any('127.0.0.1:1082 (LISTEN)' in l and l.startswith('MacPacket') for l in rows)
    peers=[l.split('->',1)[1].split()[0] for l in rows if l.startswith('Claude') and '->' in l]
    outside=sum(not s.startswith(('127.','[::1]:')) for s in peers)
    return int(up),peers.count(PROXY),outside
import asyncio, re, signal, json
HOST='127.0.0.1'
APP='/Applications/Claude.app/Contents/MacOS/Claude'
FIREFOX='/Applications/Firefox.app/Contents/MacOS/firefox'
INTERVAL=6
LEASE=12
def note(msg):
    text=datetime.datetime.now().astimezone().isoformat(timespec='seconds')+' '+msg
    print(text,flush=True)
    LOG.mkdir(mode=0o700,parents=True,exist_ok=True)
    if (LOG/'events.log').exists() and (LOG/'events.log').stat().st_size>1024*1024:
        (LOG/'events.log').replace(LOG/'previous.log')
    with (LOG/'events.log').open('a') as f:print(text,file=f)
def desktop_open():
    r=subprocess.run(['/usr/sbin/lsof','-n','-a','-c','Claude','-d','txt','-Fn'],capture_output=True,text=True,timeout=5)
    if r.returncode not in (0,1) or (r.returncode and r.stderr):raise RuntimeError('无法核实桌面端进程')
    return 'n'+APP in r.stdout.splitlines()
import plistlib
LULU=Path('/Library/Objective-See/LuLu')
FILTER=Path('/Library/Preferences/com.apple.networkextension.plist')
EXT=Path('/Library/SystemExtensions/db.plist')
RULES=LULU/'rules.plist'
PREF=LULU/'preferences.plist'
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def readplist(path):
    with path.open('rb') as f:return plistlib.load(f)
def resolve(o,v):
    return o[v.data] if isinstance(v,plistlib.UID) and v.data else None
def firewall():
    ext='com.objective-see.lulu.extension'
    require(any(e.get('identifier')==ext and e.get('state')=='activated_enabled' and e.get('teamID')=='VBG97UB4TA' for e in readplist(EXT)['extensions']),'LuLu 扩展未启用')
    o=readplist(FILTER)['$objects']
    enabled=False
    for c in o:
        if not isinstance(c,dict) or 'ContentFilter' not in c: continue
        f=resolve(o,c['ContentFilter']) or {}
        p=resolve(o,f.get('Provider')) or {}
        if resolve(o,p.get('DataProviderBundleIdentifier'))==ext and f.get('Enabled') and p.get('FilterSockets'):enabled=True
    require(enabled,'LuLu 网络过滤未开启')
    pref=readplist(PREF)
    require(pref.get('disabled')==False and pref.get('passiveMode')==False and not pref.get('blockMode'),'LuLu 模式已变化')
    require(pref.get('allowLocalHost')==False,'LuLu 仍全局放行 localhost，已阻止启动')
    rules(readplist(RULES)['$objects'])
def rules(o):
    targets={APP,'/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper','/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt'}
    blocked=set()
    allowed=set()
    for r in o:
        if not isinstance(r,dict) or 'action' not in r:continue
        def get(k):return resolve(o,r.get(k))
        if get('isDisabled'):continue
        path=get('path')
        if path not in targets:
            require(not (get('action')==1 and (path=='*' or 'Q6L2SF6YDW' in str(get('key')))),'存在额外放行规则')
            continue
        require('Q6L2SF6YDW' in str(get('key')) and not get('isEndpointAddrRegex'),'Claude 规则标识有变化')
        if get('action')==1:
            require(get('endpointAddr')=='127.0.0.1' and str(get('endpointPort'))==str(PORT) and get('endpointHost') in (None,'127.0.0.1') and not any(get(k) for k in ('expiration','pid')),'Claude 放行规则不符合专用端口要求')
            allowed.add(path)
        elif get('action')==0 and get('endpointAddr')==get('endpointPort')=='*' and not any(get(k) for k in ('expiration','pid','endpointHost')):
            blocked.add(path)
    require(allowed==targets,'Guard 专用放行规则不完整')
    require(blocked==targets,'Claude 或辅助程序的拦截规则缺失')
def local():
    firewall()
    up,bypass,outside=snapshot()
    require(not bypass,'发现客户端绕过转发')
    require(up,'小火箭端口不可用')
    require(not outside,'Claude 存在非本机连接')
def signed():
    p=subprocess.run(['/usr/bin/codesign','--verify','--strict','-R=anchor apple generic and certificate leaf[subject.OU] = "Q6L2SF6YDW" and identifier "com.anthropic.claudefordesktop"','/Applications/Claude.app'],capture_output=True,timeout=15)
    require(p.returncode==0,'Claude 签名或完整性未通过')
def check(base):
    local()
    verify(base)
class Gate:
    def __init__(self,upstream=1082):
        self.upstream=upstream
        self.live=set()
        self.guard=lambda:True
        self.until=0
        self.deadline=0
        self.accepted=0
        self.locked=False
        self.rounds=0
        self.epoch=0
    def stop(self):
        self.epoch+=1
        self.deadline=0
        self.locked=True
        for w in list(self.live):w.transport.abort()
    def valid(self):
        if self.deadline and (time.time()>=self.deadline or time.monotonic()>=self.until or not self.guard()):self.stop()
        return not self.locked and self.deadline>0
    def passed(self):
        if self.locked or (self.deadline and not self.valid()):return
        self.rounds+=1
        if self.rounds>=3:
            self.deadline=time.time()+LEASE
            self.until=time.monotonic()+LEASE
    async def handle(self,reader,writer,header=None):
        other=None
        tasks=[]
        start=self.epoch
        self.live.add(writer)
        try:
            if not self.valid() or len(self.live)>256:return
            if header is None:header=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),5)
            m=re.fullmatch(rb'CONNECT ([a-zA-Z0-9.-]{1,253}):443 HTTP/1\.[01]',header.split(b'\r\n')[0])
            if not m or not self.valid():return
            name=m[1]
            if not re.fullmatch(rb'(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}',name):return
            if name.lower().endswith((b'.local',b'.localhost',b'.internal')):return
            src,other=await asyncio.wait_for(asyncio.open_connection(HOST,self.upstream),3)
            self.live.add(other)
            if not self.valid() or start!=self.epoch:return
            target=name+b':443'
            other.write(b'CONNECT '+target+b' HTTP/1.1\r\nHost: '+target+b'\r\n\r\n')
            await other.drain()
            response=await asyncio.wait_for(src.readuntil(b'\r\n\r\n'),8)
            if response.split(b' ')[1]!=b'200' or not self.valid():return
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            self.accepted+=1
            if self.accepted==1:print('隧道已连接',flush=True)
            async def pipe(r,w):
                while True:
                    block=await r.read(32768)
                    if not block or not self.valid() or self.epoch!=start:return
                    w.write(block)
                    await w.drain()
            tasks=[asyncio.create_task(pipe(reader,other)),asyncio.create_task(pipe(src,writer))]
            await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        except (OSError,asyncio.IncompleteReadError,asyncio.LimitOverrunError,IndexError,asyncio.TimeoutError):pass
        finally:
            for t in tasks:t.cancel()
            for w in (writer,other):
                if w:
                    self.live.discard(w)
                    w.close()
            if tasks:await asyncio.gather(*tasks,return_exceptions=True)
PORT=18443
FF_TARGETS={FIREFOX:'org.mozilla.firefox',str(Path(FIREFOX).parent/'plugin-container.app/Contents/MacOS/plugin-container'):'org.mozilla.plugincontainer'}
MAIL='https://mail.google.com/mail/u/0/#inbox'
def mail_rules(o):
    allowed=set()
    blocked=set()
    for obj in o:
        if not isinstance(obj,dict) or 'action' not in obj:continue
        def get(k):return resolve(o,obj.get(k))
        if get('isDisabled'):continue
        path=get('path')
        key=str(get('key'))
        if path not in FF_TARGETS:
            require(not (get('action')==1 and (path=='*' or any(key.startswith(x+':') for x in FF_TARGETS.values()))),'Firefox 有额外放行')
            continue
        require(key.startswith(FF_TARGETS[path]+':') and '43AQ936H96' in key and not get('isEndpointAddrRegex'),'Firefox 规则身份异常')
        permanent=not any(get(k) for k in ('pid','expiration'))
        if get('action')==1:
            require(permanent and get('endpointAddr')=='127.0.0.1' and str(get('endpointPort'))==str(PORT) and get('endpointHost') in (None,'127.0.0.1'),'Firefox 放行范围异常')
            allowed.add(path)
        elif get('action')==0 and permanent and get('endpointAddr')==get('endpointPort')=='*' and not get('endpointHost'):
            blocked.add(path)
    require(blocked==allowed==set(FF_TARGETS),'请先完成 Firefox 防火墙规则，邮箱未启动')
def mail_preflight():
    firewall()
    mail_rules(readplist(RULES)['$objects'])
    for path,ident in FF_TARGETS.items():
        result=subprocess.run(['/usr/bin/codesign','--verify','--strict','-R=anchor apple generic and certificate leaf[subject.OU] = "43AQ936H96" and identifier "'+ident+'"',path],capture_output=True,timeout=8)
        require(result.returncode==0,'Firefox 签名未通过')
def firefox_args(profile,addr):
    require(addr=='http://127.0.0.1:'+str(PORT),'邮箱端口异常')
    require(profile.resolve()==profile,'邮箱目录异常')
    profile.mkdir(mode=0o700,exist_ok=True)
    require(profile.is_dir() and profile.stat().st_uid==os.getuid() and not profile.stat().st_mode&0o077,'邮箱目录权限异常')
    for name in ('user.js','prefs.js','cookies.sqlite','places.sqlite','logins.json','key4.db','storage','extensions'):
        f=profile/name
        require(not f.is_symlink() and not (f.is_file() and f.stat().st_nlink>1),'邮箱资料存在共享链接')
    prefs={'network.proxy.type':1,'network.proxy.http':HOST,'network.proxy.http_port':PORT,
           'network.proxy.ssl':HOST,'network.proxy.ssl_port':PORT,'network.proxy.no_proxies_on':'',
           'network.proxy.failover_direct':False,'network.proxy.allow_hijacking_localhost':True,
           'network.http.http3.enable':False,'network.trr.mode':5,'network.dns.disablePrefetch':True,
           'network.prefetch-next':False,'network.predictor.enabled':False,'network.http.speculative-parallel-limit':0,
           'media.peerconnection.enabled':False,'network.captive-portal-service.enabled':False,
           'network.connectivity-service.enabled':False,'browser.shell.checkDefaultBrowser':False,
           'browser.aboutwelcome.enabled':False,'browser.startup.page':1,'browser.startup.homepage':MAIL,
           'browser.startup.homepage_override.mstone':'ignore','browser.sessionstore.resume_from_crash':False,
           'browser.newtabpage.enabled':False,'identity.fxaccounts.enabled':False,
           'signon.rememberSignons':False,'browser.formfill.enable':False,'dom.security.https_only_mode':True,
           'datareporting.healthreport.uploadEnabled':False,'toolkit.telemetry.enabled':False}
    data=''.join('user_pref('+json.dumps(k)+', '+json.dumps(v)+');\n' for k,v in sorted(prefs.items()))
    f=profile/'user.js'
    if not f.exists():
        with f.open('x') as out:out.write(data)
    require(f.read_text()==data,'邮箱代理配置已变化，拒绝打开')
    return [FIREFOX,'-no-remote','-profile',str(profile),'-url',MAIL]
def profile_pid():
    lock=PROFILE/'.parentlock'
    if not lock.exists():return None
    require(not lock.is_symlink() and lock.resolve()==lock and lock.stat().st_uid==os.getuid(),'Firefox 目录锁异常')
    q=subprocess.run(['/usr/sbin/lsof','-nP','-a','-c','firefox','-Fpcn',str(lock)],capture_output=True,text=True,timeout=4)
    if q.returncode==1 and not q.stdout and not q.stderr:return None
    require(not q.returncode and not q.stderr,'无法读取 Firefox 目录锁')
    ids=[int(l[1:]) for l in q.stdout.splitlines() if l.startswith('p') and l[1:].isdigit()]
    require(len(ids)==1 and 'n'+str(lock) in q.stdout.splitlines(),'Firefox 目录占用异常')
    exe=subprocess.run(['/usr/sbin/lsof','-nP','-a','-p',str(ids[0]),'-d','txt','-Fn'],capture_output=True,text=True,timeout=4)
    require(not exe.returncode and not exe.stderr and 'n'+FIREFOX in exe.stdout.splitlines(),'不是已安装的 Firefox')
    return ids[0]
def browser_connections(pid):
    p=subprocess.run(['/usr/sbin/lsof','-nP','-R','-a','-c','firefox','-c','plugin-contain','-i','-FpcRfnPt'],capture_output=True,text=True,timeout=4)
    if p.returncode==1 and not p.stderr and not p.stdout:return 0
    require(not p.stderr and p.stdout,'网络状态未知')
    return browser_count(p.stdout,str(pid))
def browser_count(rows,pid):
    parent={}
    sockets=[]
    proc=proto=''
    for row in rows.splitlines():
        code,val=row[:1],row[1:]
        if code=='p':proc=val
        elif code=='R':parent[proc]=val
        elif code=='f':proto=''
        elif code=='P':proto=val
        elif code=='n':sockets.append((proc,proto,val))
    owned={pid}
    for _ in range(5):owned.update(k for k,v in parent.items() if v in owned)
    count=0
    for proc,proto,key in sockets:
        if proc not in owned:continue
        if '->' not in key:continue
        require(proto=='TCP' and key.split('->',1)[1]=='127.0.0.1:18443','专用浏览器有其他连接')
        count+=1
    return count
class Session:
    def __init__(self,base):
        self.base=base
        self.gate=Gate()
        self.gate.stop()
        self.version=0
        self.pending=set()
        self.wait_until=0
        self.paused=False
        self.asleep=False
        self.beat=time.time()
        self.signal=asyncio.Event()
        self.proc=None
        self.started=None
        self.reason=''
        self.files=()
        self.browser=None
        self.addr=None
    def invalidate(self,why):
        self.gate.stop()
        self.version+=1
        for writer in tuple(self.pending):writer.transport.abort()
        # Only brief rechecks can defer a new local CONNECT. Never replay data.
        transient=why.startswith('检测超时 · ') or why in ('手动检查，重新核验','手动恢复，重新核验')
        self.wait_until=time.monotonic()+12 if transient and self.ready() and self.proc is not None else 0
        self.signal.set()
        if why!=self.reason:
            self.reason=why
            print('LOCK '+why,flush=True)
            note('暂停 · '+why)
    def command(self,msg):
        if msg=='mail':
            if not getattr(self,'opening',False):
                self.opening=True
                self.open_task=asyncio.create_task(self.open_mail(self.version))
            return
        if msg=='beat':
            if not self.fresh() and not self.gate.locked:self.invalidate('监控中断')
            self.beat=time.time()
            return
        if msg=='sleep':self.asleep=True
        if msg=='wake':self.asleep=False
        if msg=='pause':self.paused=True
        if msg=='resume':self.paused=False
        self.invalidate('手动暂停' if self.paused else '系统休眠' if self.asleep else {'wake':'系统唤醒','network':'网络路径变化','refresh':'手动检查','resume':'手动恢复'}.get(msg,'环境变化')+'，重新核验')
    def fresh(self):
        return 0<=time.time()-self.beat<4
    def ready(self):
        return self.fresh() and not self.paused and not self.asleep
    def stamp(self):
        return tuple(f.stat().st_mtime_ns for f in (PREF,RULES,FILTER,EXT,Path(APP),ROOT/'baseline'))
    def validate(self,v):
        require(v==self.version and self.ready(),'环境变化，重新核验')
        current=self.stamp()
        if self.files!=current:
            fields=('LuLu 偏好设置','LuLu 规则','系统网络配置','系统扩展','Claude 程序','出口基准')
            changes=[name for name,old,new in zip(fields,self.files,current) if old!=new]
            raise RuntimeError('文件变动 · '+('、'.join(changes) or '本机配置'))
    async def open_mail(self,v):
        try:
            require(self.gate.valid(),'请先通过核验')
            await asyncio.to_thread(mail_preflight)
            self.validate(v)
            require(self.proc and self.proc.poll() is None and self.gate.valid(),'等待核验通过')
            pid=await asyncio.to_thread(profile_pid)
            self.validate(v)
            require(self.gate.valid(),'等待核验')
            if pid is not None:
                print('FOCUS '+str(pid),flush=True)
                return
            require(self.browser is None or self.browser.poll() is not None,'Firefox 正在启动，请稍候')
            launch=firefox_args(PROFILE,self.addr)
            self.validate(v)
            require(self.gate.valid(),'重新检查网络')
            self.browser=subprocess.Popen(launch,start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            print('WEB 正在打开 Gmail · 请自行登录专用账号',flush=True)
        except Exception as e:
            print('WEB '+(str(e) if isinstance(e,RuntimeError) else '无法打开 Firefox 邮箱'),flush=True)
        finally:self.opening=False
    async def browser_monitor(self):
        last=None
        while True:
            try:
                if self.browser and self.browser.poll() is not None:self.browser=None
                pid=await asyncio.to_thread(profile_pid)
                if pid is None:
                    msg='Firefox 正在启动' if self.browser else '专用 Firefox 未运行 · 点击打开邮箱'
                elif not self.gate.valid():
                    msg='Firefox 已打开 · 转发暂停'
                else:
                    count=await asyncio.to_thread(browser_connections,pid)
                    if not self.gate.valid():msg='Firefox 已打开 · 转发暂停'
                    elif count:msg='Firefox 已打开 · 采样到 %d 条 Guard 连接'%count
                    else:msg='Firefox 已打开 · 当前无活动连接'
            except Exception:
                msg='Firefox 状态未确认，请暂勿登录'
            if msg!=last:
                print('WEB '+msg,flush=True)
                last=msg
            await asyncio.sleep(3)
    async def monitor(self):
        while True:
            if self.proc and self.proc.poll() is not None:
                self.gate.stop()
                if self.started and (self.proc.returncode!=0 or time.monotonic()-self.started<2):
                    note('Claude 未能完成启动，退出码 '+str(self.proc.returncode))
                    raise RuntimeError('客户端启动失败，请重新打开')
                return
            if self.gate.locked and not self.reason and self.proc:
                self.invalidate('核验已过期')
            if not self.gate.locked:
                try:
                    require(self.fresh(),'监控心跳中断')
                    require(self.gate.valid(),'核验过期')
                    self.validate(self.version)
                    r,w=await asyncio.wait_for(asyncio.open_connection(HOST,self.gate.upstream),.65)
                    w.close()
                except RuntimeError as e:
                    self.invalidate(str(e))
                except asyncio.TimeoutError:
                    self.invalidate('本地代理端口连接超时')
                except OSError as e:
                    self.invalidate('本地代理或配置不可用 · '+type(e).__name__)
                except Exception as e:
                    self.invalidate('监控异常 · '+type(e).__name__)
            await asyncio.sleep(.5)
    async def verify(self):
        v=self.version
        self.files=self.stamp()
        if (self.browser and self.browser.poll() is None) or await asyncio.to_thread(profile_pid):await asyncio.to_thread(mail_preflight)
        require((ROOT/'baseline').read_text().split()==self.base,'基准已变更，请检查')
        await asyncio.to_thread(firewall)
        await asyncio.to_thread(signed)
        require(self.ready(),'等待监控恢复')
        for i in range(3):
            self.validate(v)
            await asyncio.to_thread(check,self.base)
            self.validate(v)
            print('STEP '+str(i+1),flush=True)
            if i<2:await asyncio.sleep(.8)
        candidate=Gate()
        candidate.guard=lambda:self.ready() and self.version==v
        for _ in range(3):candidate.passed()
        # The live listener stays locked while a private probe tests forwarding.
        trial=await asyncio.start_server(candidate.handle,HOST,0,limit=16384)
        try:
            async with trial:
                addr='http://127.0.0.1:'+str(trial.sockets[0].getsockname()[1])
                p=await asyncio.to_thread(subprocess.run,['/usr/bin/curl','-q','-fsS','--max-time','5','--noproxy','','-x',addr,'https://api.ipify.org'],capture_output=True,timeout=7)
                require(not p.returncode and hashlib.sha256(b'ip='+p.stdout.strip()+b'\n').hexdigest()==self.base[0] and candidate.accepted and candidate.valid(),'转发测试未通过')
                await asyncio.to_thread(local)
                self.validate(v)
        finally:candidate.stop()
        return v
    async def serve(self,r,w):
        if not self.gate.locked:
            return await self.gate.handle(r,w)
        deadline=self.wait_until
        v=self.version
        if not self.ready() or time.monotonic()>=deadline or len(self.pending)>=32:
            w.close()
            return
        self.pending.add(w)
        handed=False
        try:
            header=await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),min(3,max(.001,deadline-time.monotonic())))
            if not header.startswith(b'CONNECT '):return
            while self.version==v and self.ready() and time.monotonic()<deadline:
                if r.at_eof() or w.is_closing():return
                if self.gate.valid():
                    self.validate(v)
                    self.pending.discard(w)
                    handed=True
                    return await self.gate.handle(r,w,header)
                await asyncio.sleep(.05)
        except (RuntimeError,OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):pass
        finally:
            self.pending.discard(w)
            if not handed:w.close()
    async def cycle(self,addr):
        delay=3
        while True:
            self.signal.clear()
            if not self.ready():
                await asyncio.sleep(.3)
                continue
            live_check=not self.gate.locked
            try:
                if self.gate.locked:
                    v=await self.verify()
                    if self.proc is None:require(not await asyncio.to_thread(desktop_open),'请退出原 Claude')
                    self.validate(v)
                    g=Gate()
                    g.guard=lambda:self.ready() and self.version==v
                    for _ in range(3):g.passed()
                    self.gate=g
                    if self.proc is None:
                        env=os.environ.copy()
                        for key in ('http_proxy','https_proxy','HTTP_PROXY','HTTPS_PROXY'):env[key]=addr
                        env['no_proxy']=env['NO_PROXY']='localhost,127.0.0.1,::1'
                        args=[APP,'--proxy-server='+addr,'--disable-quic']
                        self.started=time.monotonic()
                        self.proc=subprocess.Popen(args,env=env,start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    self.reason=''
                    note('日本双栈匹配 · LuLu 配置核验通过 · 专用转发开启')
                    delay=3
                else:
                    v=self.version
                    await asyncio.to_thread(check,self.base)
                    self.validate(v)
                    require(self.fresh(),'监控心跳中断')
                    require(self.gate.valid(),'核验过期')
                    self.gate.passed()
                print('OK '+str(self.gate.accepted),flush=True)
                wait=INTERVAL
            except Exception as e:
                reason=str(e) if isinstance(e,(RuntimeError,ValueError)) else '无法完成检查 · '+type(e).__name__
                if isinstance(e,subprocess.TimeoutExpired):
                    reason='检查超时 · '+Path(e.cmd[0]).name
                if not self.signal.is_set():
                    self.invalidate(reason[:80])
                    self.signal.clear()
                if live_check and (isinstance(e,subprocess.TimeoutExpired) or reason.startswith('检测超时 · ')):
                    # Already locked. Restart the complete verification immediately.
                    wait=0
                else:
                    wait=delay
                    delay=min(60,delay*2)
            try:await asyncio.wait_for(self.signal.wait(),wait)
            except asyncio.TimeoutError:pass
    async def run(self):
        loop=asyncio.get_running_loop()
        pending=bytearray()
        def receive():
            data=os.read(0,2048)
            if not data:
                self.gate.stop()
                os._exit(0)
            pending.extend(data)
            while b'\n' in pending:
                i=pending.index(10)
                self.command(pending[:i].decode())
                del pending[:i+1]
        loop.add_reader(0,receive)
        try:server=await asyncio.start_server(self.serve,HOST,PORT,limit=16384)
        except OSError:raise RuntimeError('专用端口已被占用，拒绝启动')
        async with server:
            addr='http://127.0.0.1:'+str(server.sockets[0].getsockname()[1])
            self.addr=addr
            tasks=[asyncio.create_task(self.monitor()),asyncio.create_task(self.cycle(addr)),asyncio.create_task(self.browser_monitor())]
            try:
                done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                for t in done:t.result()
            finally:
                self.gate.stop()
                for t in tasks:t.cancel()
                loop.remove_reader(0)
                note('已结束转发')
async def main():
    app=ROOT.parent.parent
    require(subprocess.run(['/usr/bin/codesign','--verify','--strict',str(app)],capture_output=True,timeout=10).returncode==0,'Guard 文件校验失败')
    base=(ROOT/'baseline').read_text().split()
    require(len(base)==2 and all(re.fullmatch('[0-9a-f]{64}',x) for x in base),'出口基准无效')
    s=Session(base)
    if sys.argv[1]=='5':
        async def tick():
            while True:
                s.command('beat')
                await asyncio.sleep(.5)
        t=asyncio.create_task(tick())
        try:
            await s.verify()
        finally:t.cancel()
        print('真实转发测试通过，未启动应用',flush=True)
    elif sys.argv[1]=='4':await s.run()
if __name__=='__main__':
    try:asyncio.run(main())
    except Exception as e:
        print('停止：'+str(e),flush=True)
        sys.exit(1)
