import AppKit
import Foundation
import Darwin
import UserNotifications

// MARK: - Constants

private func resolveBinary(_ name: String) -> String {
    let candidates = [
        "/opt/local/bin/\(name)",      // MacPorts
        "/opt/homebrew/bin/\(name)",   // Homebrew (Apple Silicon)
        "/usr/local/bin/\(name)",      // Homebrew (Intel) / manual
    ]
    for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
        return path
    }
    return candidates[0]
}

private var clamscanPath: String { resolveBinary("clamscan") }
private var freshclamPath: String { resolveBinary("freshclam") }
private let logPath = (NSHomeDirectory() as NSString).appendingPathComponent("Library/Logs/clambar.log")
private let downloadsPath = (NSHomeDirectory() as NSString).appendingPathComponent("Downloads")

// MARK: - Single instance

private var lockFD: Int32 = -1

private func acquireSingleInstanceLock() -> Bool {
    let support = (NSHomeDirectory() as NSString).appendingPathComponent("Library/Application Support/ClamBar")
    try? FileManager.default.createDirectory(atPath: support, withIntermediateDirectories: true)
    let lockPath = (support as NSString).appendingPathComponent(".clambar.lock")
    lockFD = open(lockPath, O_CREAT | O_RDWR, 0o600)
    if lockFD < 0 { return false }
    return flock(lockFD, LOCK_EX | LOCK_NB) == 0
}

// MARK: - Helpers

private struct CommandResult {
    var status: Int32
    var output: String
}

private final class PipeBox {
    var data = Data()
}

private let logLock = NSLock()

private func runCommand(_ path: String, _ args: [String], timeout: TimeInterval = 120) -> CommandResult {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: path)
    proc.arguments = args
    let pipe = Pipe()
    proc.standardOutput = pipe
    proc.standardError = pipe
    let box = PipeBox()
    let done = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .utility).async {
        box.data = pipe.fileHandleForReading.readDataToEndOfFile()
        done.signal()
    }
    do {
        try proc.run()
    } catch {
        return CommandResult(status: -1, output: error.localizedDescription)
    }
    if done.wait(timeout: .now() + timeout) == .timedOut {
        if proc.isRunning { proc.terminate() }
        if done.wait(timeout: .now() + 2) == .timedOut, proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
        _ = done.wait(timeout: .now() + 1)
        proc.waitUntilExit()
        let out = String(data: box.data, encoding: .utf8) ?? ""
        return CommandResult(status: proc.terminationStatus == 0 ? -9 : proc.terminationStatus, output: out)
    }
    proc.waitUntilExit()
    return CommandResult(status: proc.terminationStatus, output: String(data: box.data, encoding: .utf8) ?? "")
}

private func truncateMenu(_ text: String, max: Int) -> String {
    guard text.count > max else { return text }
    return String(text.prefix(max - 1)) + "…"
}

private func appendLog(_ line: String) {
    logLock.lock()
    defer { logLock.unlock() }
    let stamp = ISO8601DateFormatter().string(from: Date())
    let entry = "\(stamp) \(line)\n"
    if let h = FileHandle(forWritingAtPath: logPath) {
        defer { try? h.close() }
        h.seekToEndOfFile()
        if let data = entry.data(using: .utf8) { h.write(data) }
    } else {
        FileManager.default.createFile(atPath: logPath, contents: entry.data(using: .utf8))
    }
}

private func parseDBLine(from versionOutput: String) -> String? {
    let first = versionOutput.split(separator: "\n").first.map(String.init) ?? versionOutput
    let trimmed = first.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return nil }
    let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count >= 2 else { return nil }
    let dbNum = String(parts[1])
    if parts.count >= 3 {
        let dateTokens = parts[2].split(separator: " ")
        if dateTokens.count >= 3 {
            return "DB \(dbNum) · \(dateTokens[1]) \(dateTokens[2])"
        }
    }
    return "DB \(dbNum)"
}

/// Collects clamscan output off the readability/termination threads with bounded memory.
private final class ScanCapture {
    private let lock = NSLock()
    private var tailLines: [String] = []
    private let maxTailLines = 80
    private var pendingLine = ""
    private var threats: [String] = []
    private var lastProgress = "Loading ClamAV signatures…"
    private var infectedFromSummary: Int?

    func ingest(_ chunk: String) -> String {
        lock.lock()
        defer { lock.unlock() }
        let combined = pendingLine + chunk
        var lines = combined.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r" }).map(String.init)
        if let lastChar = combined.last, lastChar != "\n" && lastChar != "\r" {
            pendingLine = lines.popLast() ?? ""
        } else {
            pendingLine = ""
        }
        for raw in lines {
            processLine(raw)
        }
        return lastProgress
    }

    func flush() {
        lock.lock()
        defer { lock.unlock() }
        if !pendingLine.isEmpty {
            processLine(pendingLine)
            pendingLine = ""
        }
    }

    private func processLine(_ raw: String) {
        let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { return }
        tailLines.append(line)
        if tailLines.count > maxTailLines {
            tailLines.removeFirst(tailLines.count - maxTailLines)
        }
        if line.hasSuffix(" FOUND") {
            threats.append(line)
        }
        if line.hasPrefix("Infected files:") {
            let num = line.split(separator: ":").last?.trimmingCharacters(in: .whitespaces) ?? ""
            infectedFromSummary = Int(num)
        }
        if line.hasPrefix("Scanning ") || line.hasSuffix(" FOUND") {
            lastProgress = line
        }
    }

    func snapshot() -> (output: String, threats: [String], infected: Int?) {
        lock.lock()
        defer { lock.unlock() }
        return (tailLines.joined(separator: "\n"), threats, infectedFromSummary)
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()
    private let workQueue = DispatchQueue(label: "com.user.clambar.work", qos: .userInitiated)
    private let stateLock = NSLock()

    enum Phase: Equatable {
        case idle
        case scanning
        case updating
        case threatsFound(Int)
    }

    private var phase: Phase = .idle
    private var menuIsOpen = false
    private var dbLine: String?
    private var scanProgress = ""
    private var threatCount = 0

    private var scanProcess: Process?
    private var scanBusy = false
    private var scanCancelled = false
    private let scanLock = NSLock()

    private var statusMenuItem: NSMenuItem?
    private var dbMenuItem: NSMenuItem?
    private var progressMenuItem: NSMenuItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        ensureLogFile()
        appendLog("ClamBar started")

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        menu.delegate = self
        statusItem.menu = menu

        updateIcon()
        rebuildMenu()

        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }

        workQueue.async { [weak self] in
            self?.refreshDBLineCache()
            DispatchQueue.main.async {
                self?.dbMenuItem?.title = self?.dbMenuItemTitle() ?? "Signatures: unknown"
                self?.rebuildMenuIfNeeded()
            }
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        menuIsOpen = true
        rebuildMenu()
    }

    func menuDidClose(_ menu: NSMenu) {
        menuIsOpen = false
    }

    private func ensureLogFile() {
        let dir = (logPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: logPath) {
            FileManager.default.createFile(atPath: logPath, contents: nil)
        }
    }

    private func refreshDBLineCache() {
        let result = runCommand(clamscanPath, ["--version"], timeout: 20)
        guard result.status == 0, let parsed = parseDBLine(from: result.output) else { return }
        stateLock.lock()
        dbLine = parsed
        stateLock.unlock()
    }

    private func cachedDBLine() -> String? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return dbLine
    }

    private func dbMenuItemTitle() -> String {
        if let dbLine = cachedDBLine() { return "Signatures: \(dbLine)" }
        return "Signatures: unavailable"
    }

    private func statusTitle() -> String {
        switch phase {
        case .idle:
            return "Idle"
        case .scanning:
            return "Scanning…"
        case .updating:
            return "Updating signatures…"
        case .threatsFound(let n):
            return n == 1 ? "1 threat found" : "\(n) threats found"
        }
    }

    private func isBusy() -> Bool {
        phase == .scanning || phase == .updating
    }

    private enum StatusBadge {
        case none
        case green
    }

    private func updateIcon() {
        guard let button = statusItem.button else { return }
        let symbolName: String
        let tint: NSColor
        var badge: StatusBadge = .none
        let tooltip = "ClamBar — \(statusTitle())"

        switch phase {
        case .idle:
            symbolName = "checkmark.shield"
            tint = .labelColor
            badge = .green
        case .scanning, .updating:
            symbolName = "checkmark.shield"
            tint = .systemOrange
        case .threatsFound:
            symbolName = "exclamationmark.shield"
            tint = .systemRed
        }

        button.title = ""
        if let img = makeStatusBarImage(symbolName: symbolName, tint: tint, badge: badge) {
            button.image = img
        } else {
            button.image = nil
            button.title = "CL"
        }
        button.toolTip = tooltip
    }

    private func makeStatusBarImage(symbolName: String, tint: NSColor, badge: StatusBadge) -> NSImage? {
        var symConfig = NSImage.SymbolConfiguration(pointSize: 13, weight: .regular)
        symConfig = symConfig.applying(NSImage.SymbolConfiguration(hierarchicalColor: tint))
        guard let symbol = NSImage(systemSymbolName: symbolName, accessibilityDescription: "ClamBar")?
            .withSymbolConfiguration(symConfig) else {
            return nil
        }
        let canvas = NSSize(width: 18, height: 18)
        let image = NSImage(size: canvas)
        image.lockFocus()
        defer { image.unlockFocus() }
        let symSize = symbol.size
        let origin = NSPoint(
            x: (canvas.width - symSize.width) / 2,
            y: (canvas.height - symSize.height) / 2
        )
        symbol.draw(in: NSRect(origin: origin, size: symSize))
        if badge == .green {
            let radius: CGFloat = 2.75
            let center = NSPoint(x: canvas.width - radius - 1.5, y: canvas.height - radius - 1.5)
            let dot = NSBezierPath(ovalIn: NSRect(
                x: center.x - radius,
                y: center.y - radius,
                width: radius * 2,
                height: radius * 2
            ))
            NSColor.white.setStroke()
            dot.lineWidth = 1
            NSColor.systemGreen.setFill()
            dot.fill()
            dot.stroke()
        }
        image.isTemplate = false
        return image
    }

    private func rebuildMenu() {
        menu.removeAllItems()
        statusMenuItem = nil
        dbMenuItem = nil
        progressMenuItem = nil

        let header = NSMenuItem(title: "ClamAV On-Demand", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)

        let status = NSMenuItem(title: statusTitle(), action: nil, keyEquivalent: "")
        status.isEnabled = false
        statusMenuItem = status
        menu.addItem(status)

        let db = NSMenuItem(title: dbMenuItemTitle(), action: nil, keyEquivalent: "")
        db.isEnabled = false
        dbMenuItem = db
        menu.addItem(db)

        if phase == .scanning, !scanProgress.isEmpty {
            let prog = NSMenuItem(title: truncateMenu(scanProgress, max: 72), action: nil, keyEquivalent: "")
            prog.isEnabled = false
            progressMenuItem = prog
            menu.addItem(prog)
        }

        menu.addItem(.separator())

        let scanPick = NSMenuItem(title: "Scan File or Folder…", action: #selector(scanFileOrFolder), keyEquivalent: "")
        scanPick.target = self
        scanPick.isEnabled = !isBusy()
        menu.addItem(scanPick)

        let scanDl = NSMenuItem(title: "Scan ~/Downloads", action: #selector(scanDownloads), keyEquivalent: "")
        scanDl.target = self
        scanDl.isEnabled = !isBusy()
        menu.addItem(scanDl)

        if phase == .scanning {
            let cancel = NSMenuItem(title: "Cancel Scan", action: #selector(cancelScan), keyEquivalent: ".")
            cancel.target = self
            menu.addItem(cancel)
        }

        menu.addItem(.separator())

        let update = NSMenuItem(title: "Update Signatures", action: #selector(updateSignatures), keyEquivalent: "")
        update.target = self
        update.isEnabled = !isBusy()
        menu.addItem(update)

        let vt = NSMenuItem(title: "Check File Hash on VirusTotal…", action: #selector(checkHashOnVirusTotal), keyEquivalent: "")
        vt.target = self
        vt.isEnabled = !isBusy()
        menu.addItem(vt)

        menu.addItem(.separator())

        let logItem = NSMenuItem(title: "View Last Report / Log…", action: #selector(openLog), keyEquivalent: "")
        logItem.target = self
        menu.addItem(logItem)

        menu.addItem(.separator())

        let quit = NSMenuItem(title: "Quit ClamBar", action: #selector(quitApp), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
    }

    private func rebuildMenuIfNeeded() {
        if menuIsOpen { rebuildMenu() }
    }

    private func setPhase(_ newPhase: Phase) {
        phase = newPhase
        updateIcon()
        statusMenuItem?.title = statusTitle()
        rebuildMenuIfNeeded()
    }

    private func updateProgressLine(_ text: String) {
        scanProgress = text
        if menuIsOpen {
            if let item = progressMenuItem {
                item.title = truncateMenu(text, max: 72)
            } else {
                rebuildMenu()
            }
        }
    }

    // MARK: Scans

    @objc private func scanFileOrFolder() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.message = "Choose a file or folder to scan with clamscan"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        startScan(path: url.path, label: url.path)
    }

    @objc private func scanDownloads() {
        startScan(path: downloadsPath, label: "~/Downloads")
    }

    private func startScan(path: String, label: String) {
        guard FileManager.default.isExecutableFile(atPath: clamscanPath) else {
            alert("Scan failed", "clamscan not found (checked /opt/local/bin, /opt/homebrew/bin, /usr/local/bin)")
            return
        }
        guard FileManager.default.fileExists(atPath: path) else {
            alert("Scan failed", "Path does not exist:\n\(path)")
            return
        }
        guard !isBusy() else { return }

        scanLock.lock()
        if scanBusy {
            scanLock.unlock()
            return
        }
        scanBusy = true
        scanCancelled = false
        scanLock.unlock()

        scanProgress = "Loading ClamAV signatures…"
        threatCount = 0
        setPhase(.scanning)
        appendLog("Scan start: \(label)")

        workQueue.async { [weak self] in
            self?.runClamScan(at: path, label: label)
        }
    }

    private func runClamScan(at path: String, label: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: clamscanPath)
        // --verbose is required: --infected alone prints only the summary, not the current file.
        proc.arguments = ["-r", "--infected", "--verbose", path]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = outPipe

        scanLock.lock()
        scanProcess = proc
        scanLock.unlock()

        let capture = ScanCapture()

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty, let chunk = String(data: data, encoding: .utf8) else { return }
            let progress = capture.ingest(chunk)
            DispatchQueue.main.async {
                self?.updateProgressLine(progress)
            }
        }

        proc.terminationHandler = { [weak self] finished in
            outPipe.fileHandleForReading.readabilityHandler = nil
            let tail = outPipe.fileHandleForReading.readDataToEndOfFile()
            if let text = String(data: tail, encoding: .utf8), !text.isEmpty {
                _ = capture.ingest(text)
            }
            capture.flush()
            let snap = capture.snapshot()
            DispatchQueue.main.async {
                self?.finishScan(
                    exitStatus: finished.terminationStatus,
                    output: snap.output,
                    threats: snap.threats,
                    infectedFromSummary: snap.infected,
                    label: label
                )
            }
        }

        do {
            try proc.run()
        } catch {
            outPipe.fileHandleForReading.readabilityHandler = nil
            scanLock.lock()
            scanProcess = nil
            scanBusy = false
            scanLock.unlock()
            DispatchQueue.main.async { [weak self] in
                appendLog("Scan error: \(error.localizedDescription)")
                self?.alert("Scan failed", error.localizedDescription)
                self?.scanProgress = ""
                self?.setPhase(.idle)
            }
        }
    }

    private func finishScan(
        exitStatus: Int32,
        output: String,
        threats: [String],
        infectedFromSummary: Int?,
        label: String
    ) {
        scanLock.lock()
        scanProcess = nil
        scanBusy = false
        let cancelled = scanCancelled
        scanCancelled = false
        scanLock.unlock()

        scanProgress = ""
        progressMenuItem = nil

        let summary = scanSummary(from: output)
        if !summary.isEmpty {
            appendLog("Scan report (\(label)):\n\(summary)")
        }

        if cancelled {
            appendLog("Scan cancelled: \(label)")
            setPhase(threatCount > 0 ? .threatsFound(threatCount) : .idle)
            postNotification(title: "Scan cancelled", body: label)
            rebuildMenu()
            return
        }

        let uniqueThreats = Array(Set(threats))
        let count = infectedFromSummary ?? uniqueThreats.count
        threatCount = (count > 0 || exitStatus == 1) ? max(count, 1) : 0

        if threatCount > 0 {
            for line in uniqueThreats {
                appendLog("Threat: \(line)")
            }
            appendLog("Scan threats (\(threatCount)): \(label)")
            setPhase(.threatsFound(threatCount))
            postNotification(
                title: threatCount == 1 ? "Threat found" : "\(threatCount) threats found",
                body: label
            )
        } else if exitStatus == 0 {
            appendLog("Scan clean: \(label)")
            setPhase(.idle)
            postNotification(title: "Scan complete — clean", body: label)
        } else {
            appendLog("Scan failed exit \(exitStatus): \(label)")
            setPhase(.idle)
            alert("Scan failed", "clamscan exited with status \(exitStatus). See \(logPath).")
            postNotification(title: "Scan failed", body: label)
        }
        rebuildMenu()
    }

    private func scanSummary(from output: String) -> String {
        guard let range = output.range(of: "----------- SCAN SUMMARY -----------") else {
            return output.split(separator: "\n").suffix(12).joined(separator: "\n")
        }
        return String(output[range.lowerBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    @objc private func cancelScan() {
        scanLock.lock()
        scanCancelled = true
        let proc = scanProcess
        scanLock.unlock()
        stopScanProcess(proc)
        updateProgressLine("Cancelling…")
    }

    private func stopScanProcess(_ proc: Process?) {
        guard let proc, proc.isRunning else { return }
        proc.terminate()
        DispatchQueue.global(qos: .utility).async {
            Thread.sleep(forTimeInterval: 1.5)
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
        }
    }

    // MARK: Signatures

    @objc private func updateSignatures() {
        let bin = freshclamPath
        guard FileManager.default.isExecutableFile(atPath: bin) else {
            alert("Update failed", "freshclam not found (checked /opt/local/bin, /opt/homebrew/bin, /usr/local/bin)")
            return
        }
        guard !isBusy() else { return }
        setPhase(.updating)
        appendLog("Signature update requested")

        workQueue.async { [weak self] in
            guard let self = self else { return }
            let escaped = bin.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            let script = "do shell script \"'\(escaped)'\" with administrator privileges"
            let result = runCommand("/usr/bin/osascript", ["-e", script], timeout: 600)
            self.refreshDBLineCache()
            DispatchQueue.main.async {
                self.dbMenuItem?.title = self.dbMenuItemTitle()
                if result.status == 0 {
                    appendLog("Signature update succeeded")
                    self.setPhase(self.threatCount > 0 ? .threatsFound(self.threatCount) : .idle)
                    self.postNotification(
                        title: "ClamAV signatures updated",
                        body: self.cachedDBLine() ?? "freshclam finished"
                    )
                } else {
                    appendLog("Signature update failed: \(result.output)")
                    self.setPhase(self.threatCount > 0 ? .threatsFound(self.threatCount) : .idle)
                    let detail = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
                    if detail.localizedCaseInsensitiveContains("user canceled")
                        || detail.localizedCaseInsensitiveContains("user cancelled") {
                        appendLog("Signature update cancelled")
                    } else {
                        self.alert(
                            "Update failed",
                            detail.isEmpty ? "freshclam failed (exit \(result.status))" : detail
                        )
                    }
                }
                self.rebuildMenu()
            }
        }
    }

    // MARK: VirusTotal hash

    @objc private func checkHashOnVirusTotal() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose a file to hash locally (file is not uploaded)"
        guard panel.runModal() == .OK, let url = panel.url else { return }

        workQueue.async { [weak self] in
            let result = runCommand("/usr/bin/shasum", ["-a", "256", url.path], timeout: 3600)
            DispatchQueue.main.async {
                guard let self = self else { return }
                guard result.status == 0 else {
                    self.alert("Hash failed", result.output.isEmpty ? "shasum failed" : result.output)
                    return
                }
                let hash = result.output.split(whereSeparator: { $0 == " " || $0 == "\t" }).first.map(String.init) ?? ""
                guard hash.count >= 64 else {
                    self.alert("Hash failed", "Unexpected shasum output")
                    return
                }
                let link = "https://www.virustotal.com/gui/file/\(hash)"
                appendLog("VirusTotal lookup: \(hash) for \(url.path)")
                if let vtURL = URL(string: link) {
                    NSWorkspace.shared.open(vtURL)
                }
            }
        }
    }

    @objc private func openLog() {
        NSWorkspace.shared.open(URL(fileURLWithPath: logPath))
    }

    @objc private func quitApp() {
        scanLock.lock()
        let scanning = scanBusy
        scanLock.unlock()
        if scanning {
            NSApp.activate(ignoringOtherApps: true)
            let panel = NSAlert()
            panel.messageText = "Cancel scan and quit?"
            panel.informativeText = "A clamscan is still running."
            panel.addButton(withTitle: "Cancel Scan and Quit")
            panel.addButton(withTitle: "Keep Scanning")
            guard panel.runModal() == .alertFirstButtonReturn else { return }
            scanLock.lock()
            scanCancelled = true
            let proc = scanProcess
            scanLock.unlock()
            if let proc, proc.isRunning {
                proc.terminate()
                let deadline = Date().addingTimeInterval(2.0)
                while proc.isRunning && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.1)
                }
                if proc.isRunning {
                    kill(proc.processIdentifier, SIGKILL)
                }
            }
        }
        appendLog("ClamBar quit")
        NSApp.terminate(nil)
    }

    private func postNotification(title: String, body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: "com.user.clambar.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
    }

    private func alert(_ title: String, _ message: String) {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSAlert()
        panel.messageText = title
        panel.informativeText = message
        panel.runModal()
    }
}

// MARK: - Entry

if !acquireSingleInstanceLock() {
    let panel = NSAlert()
    panel.messageText = "ClamBar"
    panel.informativeText = "Another instance is already running."
    panel.runModal()
} else {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
}