import Network
import AppKit
import Foundation

let root = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/ClaudeGuard")
func worker(_ mode: String) -> Process {
    let p = Process()
    p.executableURL = URL(fileURLWithPath:"/usr/bin/python3")
    p.arguments = ["-I","-B",Bundle.main.resourceURL!.appendingPathComponent("relay.py").path,mode]
    p.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
    p.standardInput = FileHandle.nullDevice
    return p
}
if CommandLine.arguments.contains("--verify-only") {
    let proc = worker("5")
    try proc.run()
    proc.waitUntilExit()
    exit(proc.terminationStatus)
}
final class GuardApp: NSObject, NSApplicationDelegate {
    let status = NSStatusBar.system.statusItem(withLength:NSStatusItem.variableLength)
    let menu = NSMenu()
    let title = NSMenuItem()
    let detail = NSMenuItem()
    let launch = NSMenuItem(title:"启动 Claude",action:#selector(start),keyEquivalent:"")
    let net = NWPathMonitor()
    var input:FileHandle?
    var paused=false
    var first=true
    var activity:NSObjectProtocol?
    let web=NSMenuItem(title:"邮箱与验证",action:#selector(browser),keyEquivalent:"")
    let webInfo=NSMenuItem()
    let health=NSMenuItem()
    let pause=NSMenuItem(title:"紧急暂停转发",action:#selector(toggle),keyEquivalent:"")
    let test = NSMenuItem(title:"重新核验",action:#selector(check),keyEquivalent:"")
    var job: Process?
    var why = ""
    var finishing = false
    var lastCheck = Date()
    var timer: Timer?
    var running = false
    var current: NSRunningApplication? {
        NSRunningApplication.runningApplications(withBundleIdentifier:"com.anthropic.claudefordesktop").first
    }
    var panel:NSWindow?
    var heading=NSTextField(labelWithString:"")
    var subtitle=NSTextField(wrappingLabelWithString:"")
    var checked=NSTextField(labelWithString:"")
    var scope=NSTextField(labelWithString:"")
    var badge=NSImageView()
    var actions=[NSButton]()
    func updatePanel() {
        guard panel != nil else{return}
        heading.stringValue=title.title
        subtitle.stringValue=detail.title
        checked.stringValue=health.title
        scope.stringValue=webInfo.title
        scope.toolTip=webInfo.title
        badge.image=status.button?.image
        badge.contentTintColor=running ? .systemGreen : (paused || title.title=="已锁定" || title.title=="已停止" ? .systemOrange : .secondaryLabelColor)
        actions[0].title=launch.title
        actions[0].isEnabled = !paused && (job == nil || running)
        actions[1].title=pause.title
        actions[1].isEnabled=pause.isEnabled
        actions[2].isEnabled=test.isEnabled && !paused
        actions[3].isEnabled=web.isEnabled
    }
    @objc func controls() {
        if panel == nil {
            let w=NSWindow(contentRect:NSMakeRect(0,0,480,332),styleMask:[.titled,.closable,.miniaturizable],backing:.buffered,defer:false)
            w.title="Claude Guard  ·  2.8"
            w.isReleasedWhenClosed=false
            w.collectionBehavior = [.moveToActiveSpace]
            let view=w.contentView!
            func place(_ v:NSView,_ x:Int,_ y:Int,_ width:Int,_ height:Int) {
                v.frame=NSMakeRect(CGFloat(x),CGFloat(y),CGFloat(width),CGFloat(height))
                view.addSubview(v)
            }
            badge.imageScaling = .scaleProportionallyUpOrDown
            place(badge,24,250,50,50)
            heading.font = .systemFont(ofSize:23,weight:.semibold)
            place(heading,90,269,365,32)
            checked.textColor = .secondaryLabelColor
            place(checked,90,243,365,22)
            subtitle.maximumNumberOfLines=2
            subtitle.font = .systemFont(ofSize:14)
            place(subtitle,26,190,428,42)
            let divider=NSBox()
            divider.boxType = .separator
            place(divider,26,182,428,1)
            func add(_ text:String,_ action:Selector,_ x:Int,_ y:Int,_ width:Int) {
                let b=NSButton(title:text,target:self,action:action)
                b.bezelStyle = .rounded
                actions.append(b)
                place(b,x,y,width,34)
            }
            add("启动 Claude",#selector(start),18,132,148)
            add("紧急暂停转发",#selector(toggle),166,132,156)
            add("重新核验",#selector(check),322,132,140)
            add("邮箱与验证",#selector(browser),18,93,156)
            add("查看记录",#selector(log),174,93,123)
            add("退出 Guard",#selector(finish),297,93,165)
            scope.textColor = .secondaryLabelColor
            scope.lineBreakMode = .byTruncatingTail
            place(scope,26,59,428,22)
            let hint=NSTextField(labelWithString:"从 Firefox 收取验证邮件。请在发起登录的设备确认。")
            hint.textColor = .secondaryLabelColor
            place(hint,26,28,430,22)
            w.center()
            panel=w
        }
        updatePanel()
        NSApp.activate(ignoringOtherApps:true)
        panel?.deminiaturize(nil)
        panel?.makeKeyAndOrderFront(nil)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool {false}
    func show(_ label:String,_ extra:String,_ icon:String) {
        web.isEnabled=running && !paused
        title.title=label
        detail.title=extra
        status.button?.image=NSImage(systemSymbolName:icon,accessibilityDescription:label)
        status.button?.title = " " + label
        status.button?.toolTip = extra
        updatePanel()
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE,SIG_IGN)
        status.menu=menu
        let n=NSWorkspace.shared.notificationCenter
        n.addObserver(self,selector:#selector(sleeping),name:NSWorkspace.willSleepNotification,object:nil)
        n.addObserver(self,selector:#selector(waking),name:NSWorkspace.didWakeNotification,object:nil)
        net.pathUpdateHandler = { [weak self] _ in DispatchQueue.main.async {
            guard let s=self else{return}
            if s.first {s.first=false} else {s.lock("network","网络发生变化")}
        }}
        net.start(queue:DispatchQueue(label:"guard.path"))
        health.isEnabled=false;health.title="仅保护经此入口的 HTTPS"
        pause.target=self;pause.isEnabled=false
        menu.autoenablesItems=false
        title.isEnabled=false
        detail.isEnabled=false
        menu.addItem(title);menu.addItem(detail);menu.addItem(health);menu.addItem(.separator())
        let openPanel=NSMenuItem(title:"控制窗口",action:#selector(controls),keyEquivalent:"")
        openPanel.target=self
        menu.addItem(openPanel)
        launch.target=self;test.target=self
        menu.addItem(launch);web.target=self;web.isEnabled=false;webInfo.isEnabled=false
        webInfo.title="Firefox · 仅用于 Gmail 收信与登录确认"
        menu.addItem(web);menu.addItem(webInfo);menu.addItem(.separator())
        menu.addItem(test);menu.addItem(pause)
        let logs=NSMenuItem(title:"查看本机记录",action:#selector(log),keyEquivalent:"")
        logs.target=self;menu.addItem(logs)
        let end=NSMenuItem(title:"退出 Claude Guard",action:#selector(finish),keyEquivalent:"")
        end.target=self; menu.addItem(.separator());menu.addItem(end)
        let t=Timer(timeInterval:0.8,repeats:true){[weak self] _ in self?.tick()}
        timer=t;RunLoop.main.add(t,forMode:.common)
        start()
    }
    func send(_ msg:String) {
        if let h=input {try? h.write(contentsOf:Data((msg+"\n").utf8))}
    }
    @objc func log(){NSWorkspace.shared.open(root.appendingPathComponent("events.log"))}
    @objc func browser(){if running && !paused {send("mail")}}
    @objc func sleeping(){lock("sleep","系统即将休眠")}
    @objc func waking(){lock("wake","唤醒后核验")}
    func lock(_ msg:String,_ reason:String) {
        guard input != nil else{return}
        running=false;send(msg)
        health.title="转发暂停 · 仅允许原出口"
        show(paused ? "已暂停":"核验中",paused ? "点击恢复后重新核验":reason,"shield.slash")
    }
    @objc func toggle(){
        paused.toggle();pause.title=paused ? "恢复并重新核验":"紧急暂停转发"
        lock(paused ? "pause":"resume","重新核验")
    }
    func tick() {
        send("beat")
        if job == nil && !finishing && current == nil && launch.title == "显示原 Claude" {
            launch.title="启动 Claude"; start(); return
        }
        if running && Date().timeIntervalSince(lastCheck)>12 {
            lock("refresh","上次核验已过期")
        }
    }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool {
        if job == nil && current == nil && !finishing {start()}
        controls()
        return true
    }
    @objc func start() {
        if paused {controls();return}
        if let app=current {
            if job == nil {
                launch.title="显示原 Claude"
                show("等待退出","请保存工作后按 ⌘Q 退出 Claude，随后自动核验启动","pause.circle")
            }
            app.activate(options:[])
            return
        }
        if job == nil {begin("4")}
    }
    @objc func check(){if job == nil {begin("5")} else if !paused {lock("refresh","手动核验")}}
    func begin(_ mode:String) {
        running=false; why=""
        launch.title="显示 Claude";test.isEnabled=mode=="4";pause.isEnabled=mode=="4"
        health.title="检查 LuLu、应用签名和出口"
        activity=ProcessInfo.processInfo.beginActivity(options:[.userInitiatedAllowingIdleSystemSleep],reason:"本地转发与出口核验")
        show("正在核验","核对代理、IPv4 和 IPv6","hourglass")
        let p=worker(mode)
        let control=Pipe()
        if mode=="4" {p.standardInput=control;input=control.fileHandleForWriting}
        let pipe=Pipe()
        p.standardOutput=pipe;p.standardError=pipe
        job=p
        do {try p.run()} catch {why="无法启动本机 Python 3。";done(1,mode);return}
        pipe.fileHandleForWriting.closeFile()
        DispatchQueue.global().async {
            let data=pipe.fileHandleForReading
            var buf=Data()
            while true {
                let c=data.availableData
                if c.isEmpty {break}
                buf.append(c)
                while let n=buf.firstIndex(of:10) {
                    let line=String(decoding:buf[..<n],as:UTF8.self)
                    buf.removeSubrange(...n)
                    DispatchQueue.main.async {self.read(line)}
                }
            }
            p.waitUntilExit()
            DispatchQueue.main.async {self.done(p.terminationStatus,mode)}
        }
    }
    func read(_ line:String) {
        if line.hasPrefix("FOCUS "),let pid=Int32(line.dropFirst(6)),let app=NSRunningApplication(processIdentifier:pid),app.bundleIdentifier=="org.mozilla.firefox" {
            app.activate(options:[.activateAllWindows])
        }
        if line.hasPrefix("WEB ") {webInfo.title=String(line.dropFirst(4));updatePanel()}
        if line.hasPrefix("STEP ") && !paused {
            running=false
            show("核验中","出口核验 "+line.dropFirst(5)+" / 3 · 尚未放行","hourglass")
        }
        if line.hasPrefix("LOCK ") {
            running=false;health.title=paused ? "手动暂停 · 不会自行恢复":"自动重试 · 不切换出口"
            show(paused ? "已暂停":"已锁定",String(line.dropFirst(5)),"shield.slash.fill")
        }
        if line.hasPrefix("OK ") && !paused {
            running=true;lastCheck=Date()
            let time=DateFormatter.localizedString(from:lastCheck,dateStyle:.none,timeStyle:.medium)
            health.title="LuLu 配置通过 · 最近核验  "+time
            show("转发中","日本 · IPv4 / IPv6 匹配 · 累计隧道 "+line.dropFirst(3),"checkmark.shield.fill")
        }
        if let reason=line.components(separatedBy:"停止：").dropFirst().first {why=reason}
    }
    func done(_ code:Int32,_ mode:String) {
        try? input?.close();input=nil
        if let a=activity {ProcessInfo.processInfo.endActivity(a);activity=nil}
        webInfo.title="Firefox · 仅用于 Gmail 收信与登录确认"
        paused=false;pause.title="紧急暂停转发";pause.isEnabled=false
        health.title="仅保护经此入口的 HTTPS"
        job=nil;running=false;test.isEnabled=true;launch.title="启动 Claude"
        if finishing {NSApp.terminate(nil);return}
        if code==0 {
            show(mode=="5" ? "核验通过" : "已待命","双击图标即可重新核验并启动","shield")
            return
        }
        show("已停止",why.isEmpty ? "工作进程已结束，请重新启动":why,"exclamationmark.shield.fill")
    }
    @objc func finish() {
        finishing=true
        if let j=job,j.isRunning {j.terminate()} else {NSApp.terminate(nil)}
    }
    func applicationWillTerminate(_ n:Notification) {if let j=job,j.isRunning {j.terminate()}}
}
let app=NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate=GuardApp()
app.delegate=delegate
app.run()
