// Wiretrail for the Mac: starts the local service, shows its page in a window, and ends the service with the window.
// The page is the same as on Windows. It talks to the window through the same small channel.
// SPDX-License-Identifier: GPL-2.0-or-later
import AppKit
import WebKit

let env = ProcessInfo.processInfo.environment
let name = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "Wiretrail"
let app = Bundle.main.resourceURL!.appendingPathComponent("app")
let port = Int(env["WIRETRAIL_PORT"] ?? "") ?? 4780
let page = URL(string: "http://127.0.0.1:\(port)/")!

/// Prints a page to a PDF file and ends. The service asks for it when a report is built.
final class Printer: NSObject, WKNavigationDelegate, NSApplicationDelegate {
    let source: URL, target: URL, view: WKWebView, window: NSWindow
    init(_ from: String, _ to: String) {
        source = URL(fileURLWithPath: from); target = URL(fileURLWithPath: to)
        let paper = NSRect(x: 0, y: 0, width: 612, height: 792)
        view = WKWebView(frame: paper)
        window = NSWindow(contentRect: paper, styleMask: [.borderless], backing: .buffered, defer: false)
        super.init()
        window.contentView = view
        view.navigationDelegate = self
        view.loadFileURL(source, allowingReadAccessTo: source.deletingLastPathComponent())
        DispatchQueue.main.asyncAfter(deadline: .now() + 80) { exit(1) }
    }
    func webView(_ v: WKWebView, didFinish n: WKNavigation!) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [self] in
            let info = NSPrintInfo()
            info.paperSize = NSSize(width: 612, height: 792)
            info.topMargin = 40; info.bottomMargin = 40; info.leftMargin = 40; info.rightMargin = 40
            info.horizontalPagination = .fit; info.verticalPagination = .automatic
            info.isHorizontallyCentered = false; info.isVerticallyCentered = false
            info.jobDisposition = .save
            info.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = target
            let job = view.printOperation(with: info)
            job.showsPrintPanel = false; job.showsProgressPanel = false
            job.view?.frame = NSRect(x: 0, y: 0, width: 612, height: 792)
            job.runModal(for: window, delegate: self, didRun: #selector(done(_:ok:context:)), contextInfo: nil)
        }
    }
    func webView(_ v: WKWebView, didFail n: WKNavigation!, withError e: Error) { exit(1) }
    @objc func done(_ job: NSPrintOperation, ok: Bool, context: UnsafeMutableRawPointer?) { exit(ok ? 0 : 1) }
}

final class Main: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler, WKDownloadDelegate {
    var window: NSWindow!, view: WKWebView!, service: Process?, pageReady = false, waiting: [String] = [], leaving = false
    var log: URL!

    func applicationDidFinishLaunching(_ n: Notification) {
        menu()
        let settings = WKWebViewConfiguration()
        // The page knows one way to reach its window: the one of the Windows version. Give it the same here.
        settings.userContentController.addUserScript(WKUserScript(source: """
            window.chrome = window.chrome || {}; (() => { const list = []; window.chrome.webview = { postMessage: (m) => webkit.messageHandlers.shell.postMessage(String(m)), addEventListener: (k, f) => { if (k === "message") list.push(f); }, removeEventListener: (k, f) => { const i = list.indexOf(f); if (i >= 0) list.splice(i, 1); }, deliver: (data) => list.slice().forEach((f) => f({ data })) }; })();
            """, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        settings.userContentController.add(self, name: "shell")
        view = WKWebView(frame: .zero, configuration: settings)
        view.navigationDelegate = self; view.uiDelegate = self
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1500, height: 940), styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = name; window.minSize = NSSize(width: 900, height: 600); window.contentView = view; window.delegate = self
        window.isReleasedWhenClosed = false
        window.center(); window.setFrameAutosaveName("main"); window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        view.loadHTMLString("<body style='font:15px -apple-system;display:grid;place-items:center;height:95vh;color:#555'>Starting \(name)...</body>", baseURL: nil)
        start()
    }

    func start() {
        let fm = FileManager.default
        let data = env["WIRETRAIL_DATA"].map { URL(fileURLWithPath: $0) } ?? fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent(name)
        try? fm.createDirectory(at: data, withIntermediateDirectories: true)
        log = data.appendingPathComponent("service.log")
        fm.createFile(atPath: log.path, contents: nil)
        let p = Process(), out = try? FileHandle(forWritingTo: log)
        p.executableURL = app.appendingPathComponent("runtime/node")
        p.arguments = ["--no-warnings", app.appendingPathComponent("dist/server.mjs").path]
        p.currentDirectoryURL = app
        p.environment = env.merging(["WIRETRAIL_DATA": data.path, "WIRETRAIL_PORT": String(port), "WIRETRAIL_DESKTOP": "1", "WIRETRAIL_PRINTER": Bundle.main.executablePath!]) { a, b in b }
        p.standardOutput = out; p.standardError = out
        p.terminationHandler = { _ in DispatchQueue.main.async { [self] in if !leaving && !pageReady { check(0) } else if !leaving { failed("The service has stopped.") } } }
        do { try p.run(); service = p } catch { failed("The service could not start.\n\n\(error.localizedDescription)"); return }
        check(150)
    }
    /// Waits until the page answers. It also takes over a service that is already running.
    func check(_ left: Int) {
        var ask = URLRequest(url: page); ask.timeoutInterval = 1; ask.cachePolicy = .reloadIgnoringLocalCacheData
        URLSession.shared.dataTask(with: ask) { d, _, _ in
            let ok = d.flatMap { String(data: $0, encoding: .utf8) }?.contains("wiretrail-key") ?? false
            DispatchQueue.main.async { [self] in
                if pageReady || leaving { return }
                if ok { pageReady = true; view.load(URLRequest(url: page)) }
                else if left > 0 { DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { self.check(left - 1) } }
                else { failed("The service could not start.") }
            }
        }.resume()
    }
    func failed(_ what: String) {
        leaving = true
        let a = NSAlert(); a.messageText = what
        a.informativeText = String(((try? String(contentsOf: log, encoding: .utf8)) ?? "").suffix(900)) + "\n\nThe whole log: \(log?.path ?? "")"
        if env["WIRETRAIL_SNAPSHOT"] != nil { print(a.messageText, a.informativeText); exit(1) }
        a.runModal(); NSApp.terminate(nil)
    }

    // From the page: "ready", "quit", or the colors of the title bar.
    func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
        guard let text = m.body as? String else { return }
        if text == "quit" { NSApp.terminate(nil) }
        else if text == "ready" { let l = waiting; waiting = []; l.forEach(offer); snapshots() }
        else if text.hasPrefix("bar:") { window.appearance = NSAppearance(named: text.hasSuffix(":1") ? .darkAqua : .aqua) }
    }
    func offer(_ file: String) {
        guard pageReady, let d = try? JSONSerialization.data(withJSONObject: ["open": file]), let s = String(data: d, encoding: .utf8) else { waiting.append(file); return }
        view.evaluateJavaScript("window.chrome.webview.deliver(\(s))")
    }
    func application(_ a: NSApplication, open urls: [URL]) { for u in urls where u.isFileURL { offer(u.path) } }

    // What a browser would do for a page: choose files, save downloads, open outside links outside.
    func webView(_ v: WKWebView, runOpenPanelWith p: WKOpenPanelParameters, initiatedByFrame f: WKFrameInfo, completionHandler done: @escaping ([URL]?) -> Void) {
        let o = NSOpenPanel(); o.allowsMultipleSelection = p.allowsMultipleSelection; o.canChooseDirectories = false
        o.beginSheetModal(for: window) { r in done(r == .OK ? o.urls : nil) }
    }
    func webView(_ v: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler done: @escaping (WKNavigationActionPolicy) -> Void) {
        if a.shouldPerformDownload { done(.download); return }
        guard let u = a.request.url else { done(.cancel); return }
        if u.scheme == "about" || u.scheme == "blob" || (u.host == "127.0.0.1" && u.port == port) { done(.allow); return }
        if u.scheme == "https" { NSWorkspace.shared.open(u) }
        done(.cancel)
    }
    func webView(_ v: WKWebView, createWebViewWith c: WKWebViewConfiguration, for a: WKNavigationAction, windowFeatures w: WKWindowFeatures) -> WKWebView? { if let u = a.request.url, u.scheme == "https" || u.host == "127.0.0.1" { NSWorkspace.shared.open(u) }; return nil }
    func webView(_ v: WKWebView, navigationAction a: WKNavigationAction, didBecome d: WKDownload) { d.delegate = self }
    func webView(_ v: WKWebView, navigationResponse r: WKNavigationResponse, didBecome d: WKDownload) { d.delegate = self }
    func download(_ d: WKDownload, decideDestinationUsing r: URLResponse, suggestedFilename s: String, completionHandler done: @escaping (URL?) -> Void) {
        if let folder = env["WIRETRAIL_DOWNLOADS"] { done(URL(fileURLWithPath: folder).appendingPathComponent(s)); return }
        let p = NSSavePanel(); p.nameFieldStringValue = s; p.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        p.beginSheetModal(for: window) { r in
            if r == .OK, let u = p.url { try? FileManager.default.removeItem(at: u); done(u) } else { done(nil) }
        }
    }
    func webViewWebContentProcessDidTerminate(_ v: WKWebView) { v.reload() }

    func applicationShouldTerminateAfterLastWindowClosed(_ a: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ n: Notification) {
        leaving = true
        guard let p = service, p.isRunning else { return }
        p.terminate()
        for _ in 0..<40 where p.isRunning { usleep(50_000) }
        if p.isRunning { kill(p.processIdentifier, SIGKILL) }
    }

    /// The Mac's own menu bar. The page has Wireshark's menus; this one holds what every Mac program has, and makes Cmd+C and Cmd+V work.
    func menu() {
        let bar = NSMenu()
        func add(_ title: String, _ items: [(String, Selector?, String)?]) {
            let m = NSMenu(title: title), i = NSMenuItem(); i.submenu = m; bar.addItem(i)
            for x in items { if let x { m.addItem(withTitle: x.0, action: x.1, keyEquivalent: x.2) } else { m.addItem(.separator()) } }
        }
        add(name, [("Hide \(name)", #selector(NSApplication.hide(_:)), "h"), nil, ("Quit \(name)", #selector(NSApplication.terminate(_:)), "q")])
        add("Edit", [("Undo", Selector(("undo:")), "z"), nil, ("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a")])
        add("Window", [("Minimize", #selector(NSWindow.performMiniaturize(_:)), ""), ("Zoom", #selector(NSWindow.performZoom(_:)), ""), ("Close", #selector(NSWindow.performClose(_:)), "")])
        NSApp.mainMenu = bar
    }

    /// For the build machine: runs lines of JavaScript from a file, one after the other, and takes a picture after each.
    /// Each line is: seconds to wait, a tab, the name of the picture, a tab, the script.
    var steps: [[String]] = []
    func snapshots() {
        guard let file = env["WIRETRAIL_SNAPSHOT"], steps.isEmpty, let t = try? String(contentsOfFile: file, encoding: .utf8) else { return }
        steps = t.split(separator: "\n").map { $0.split(separator: "\t", maxSplits: 2, omittingEmptySubsequences: false).map(String.init) }
        next(0)
    }
    func next(_ i: Int) {
        if i >= steps.count { NSApp.terminate(nil); return }
        let s = steps[i]
        view.evaluateJavaScript(s[2]) { r, e in
            print("\(s[1]): \(r.map { "\($0)" } ?? "")\(e.map { " ERROR \($0)" } ?? "")"); fflush(stdout)
            DispatchQueue.main.asyncAfter(deadline: .now() + (Double(s[0]) ?? 1)) { [self] in
                view.takeSnapshot(with: nil) { image, _ in
                    if let t = image?.tiffRepresentation, let b = NSBitmapImageRep(data: t)?.representation(using: .png, properties: [:]) { try? b.write(to: URL(fileURLWithPath: env["WIRETRAIL_SNAPSHOT"]!).deletingLastPathComponent().appendingPathComponent("\(s[1]).png")) }
                    self.next(i + 1)
                }
            }
        }
    }
}

let program = NSApplication.shared
let args = CommandLine.arguments
if args.count == 4, args[1] == "--pdf" {
    program.setActivationPolicy(.prohibited)
    let p = Printer(args[2], args[3]); program.delegate = p; program.run()
} else {
    program.setActivationPolicy(.regular)
    let m = Main(); program.delegate = m; program.run()
}
