import Darwin
import Foundation
import Network

enum TransportStatus: Equatable {
    case stopped, waiting, unavailable, poweredOff, permissionDenied
    case scanning, connecting, authenticating, ready, retrying, authFailed, invalidToken

    func label(isLan: Bool) -> String {
        switch self {
        case .stopped, .waiting: return isLan ? "等待局域网连接" : "等待蓝牙"
        case .unavailable: return isLan ? "局域网不可用" : "蓝牙不可用"
        case .poweredOff: return "蓝牙已关闭"
        case .permissionDenied: return "未授权蓝牙访问"
        case .scanning: return isLan ? "正在搜索局域网显示器" : "正在搜索显示器"
        case .connecting: return isLan ? "正在连接局域网显示器" : "正在连接显示器"
        case .authenticating: return "正在验证 Token"
        case .ready: return isLan ? "局域网已连接" : "蓝牙已连接"
        case .retrying: return isLan ? "等待局域网重连" : "等待蓝牙重连"
        case .authFailed: return "Token 验证失败"
        case .invalidToken: return "Token 格式无效"
        }
    }
}

struct DiscoveredLanDevice: Identifiable, Equatable {
    let ip: String
    let port: Int
    let model: String
    var id: String { "\(ip):\(port)" }
    var endpoint: String { "\(ip):\(port)" }
}

/// Native TCP client for the on-monitor LanControlServer (default port 27892)
/// plus UDP broadcast discovery on port 27893. All callbacks run on the main queue.
final class LanClient {
    private final class Request {
        let command: CompanionProtocol.CommandName
        let data: Data
        let completion: (CompanionProtocol.Response?) -> Void

        init(command: CompanionProtocol.CommandName, data: Data, completion: @escaping (CompanionProtocol.Response?) -> Void) {
            self.command = command
            self.data = data
            self.completion = completion
        }
    }

    private var connection: NWConnection?
    private var host: String = ""
    private var port: UInt16 = CompanionProtocol.lanTcpPort
    private var token: String?
    private var retryDelay: TimeInterval = 1
    private var timer: DispatchWorkItem?
    private var pending: [Request] = []
    private var inFlight: Request?
    private var lineBuffer = CompanionProtocol.LineBuffer()

    private(set) var status: TransportStatus = .stopped {
        didSet {
            if status != oldValue { onStatus?(status) }
        }
    }

    var onStatus: ((TransportStatus) -> Void)?
    var onState: ((CompanionProtocol.Response) -> Void)?

    func start(endpoint: String, token: String) {
        stop()
        guard let normalized = Config.normalizeLan(endpoint) else {
            status = .unavailable
            return
        }
        guard CompanionProtocol.isValidToken(token) else {
            status = .invalidToken
            return
        }
        let parts = normalized.split(separator: ":")
        guard parts.count == 2, let p = UInt16(parts[1]) else {
            status = .unavailable
            return
        }
        host = String(parts[0])
        port = p
        self.token = token
        retryDelay = 1
        connectNow()
    }

    func stop() {
        token = nil
        status = .stopped
        closeConnection()
    }

    func send(_ command: CompanionProtocol.Command, completion: @escaping (CompanionProtocol.Response?) -> Void) {
        guard status == .ready, command.name != .auth, let data = command.encodeData() else {
            completion(nil)
            return
        }
        pending.append(Request(command: command.name, data: data, completion: completion))
        sendNext()
    }

    private func connectNow() {
        guard token != nil, let nwPort = NWEndpoint.Port(rawValue: port) else { return }
        closeConnection()
        status = .connecting

        let params = NWParameters.tcp
        if let tcp = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
            tcp.connectionTimeout = 4
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        connection = conn

        scheduleTimeout(5) { [weak self] in self?.recover() }

        conn.stateUpdateHandler = { [weak self] newState in
            guard let self, self.connection === conn else { return }
            switch newState {
            case .ready:
                self.beginAuth()
            case .failed, .cancelled:
                if self.status != .stopped && self.status != .authFailed {
                    self.recover()
                }
            default:
                break
            }
        }
        conn.start(queue: .main)
    }

    private func beginAuth() {
        guard let token, status == .connecting else { return }
        guard let clientNonce = CompanionProtocol.randomNonceHex(),
              let challengeData = CompanionProtocol.Command.authChallenge(clientNonce).encodeData() else {
            status = .authFailed
            closeConnection()
            return
        }
        status = .authenticating
        receiveLoop()
        pending.append(Request(command: .auth, data: challengeData) { [weak self] reply in
            guard let self, self.status == .authenticating, let reply else { return }
            guard reply.ok,
                  let serverNonce = reply.authNonce,
                  let serverProof = reply.authProof,
                  let expectedServer = CompanionProtocol.serverAuthProofHex(
                      token: token, clientNonceHex: clientNonce, serverNonceHex: serverNonce),
                  CompanionProtocol.constantTimeEqual(serverProof, expectedServer) else {
                self.status = .authFailed
                self.closeConnection()
                return
            }
            guard let clientProof = CompanionProtocol.clientAuthProofHex(
                      token: token, clientNonceHex: clientNonce, serverNonceHex: serverNonce),
                  let proofData = CompanionProtocol.Command.authProof(clientNonce, clientProof).encodeData() else {
                self.status = .authFailed
                self.closeConnection()
                return
            }
            self.pending.append(Request(command: .auth, data: proofData) { [weak self] second in
                guard let self, self.status == .authenticating, let second else { return }
                guard second.ok else {
                    self.status = .authFailed
                    self.closeConnection()
                    return
                }
                self.retryDelay = 1
                self.status = .ready
            })
            self.sendNext()
        })
        sendNext()
    }

    private func receiveLoop() {
        guard let conn = connection else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
            guard let self, self.connection === conn else { return }
            if let data, !data.isEmpty {
                for line in self.lineBuffer.append(data) {
                    guard let update = CompanionProtocol.Response.decode(line) else { continue }
                    if let req = self.inFlight, req.command == update.cmd {
                        self.timer?.cancel()
                        self.inFlight = nil
                        req.completion(update)
                        self.sendNext()
                    } else if self.status == .ready, update.cmd == .state, update.ok {
                        self.onState?(update)
                    }
                }
            }
            guard self.connection === conn else { return }
            if error != nil || isComplete {
                if self.status != .stopped && self.status != .authFailed {
                    self.recover()
                }
                return
            }
            self.receiveLoop()
        }
    }

    private func sendNext() {
        guard inFlight == nil, !pending.isEmpty, let conn = connection else { return }
        let req = pending.removeFirst()
        inFlight = req
        scheduleTimeout(8) { [weak self] in self?.recover() }
        conn.send(content: req.data, completion: .contentProcessed { [weak self] error in
            guard let self, self.connection === conn else { return }
            if error != nil {
                self.recover()
            }
        })
    }

    private func scheduleTimeout(_ seconds: TimeInterval, _ action: @escaping () -> Void) {
        timer?.cancel()
        let work = DispatchWorkItem(block: action)
        timer = work
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: work)
    }

    private func recover() {
        guard token != nil else { return }
        status = .retrying
        closeConnection()
        let delay = retryDelay
        retryDelay = min(retryDelay * 2, 15)
        scheduleTimeout(delay) { [weak self] in self?.connectNow() }
    }

    private func closeConnection() {
        timer?.cancel()
        timer = nil
        if let conn = connection {
            conn.stateUpdateHandler = nil
            conn.cancel()
            connection = nil
        }
        lineBuffer.reset()
        let abandoned = [inFlight].compactMap { $0 } + pending
        inFlight = nil
        pending.removeAll()
        for req in abandoned { req.completion(nil) }
    }

    /// Broadcast UDP probe ("GPRO_DISCOVER") on port 27893 and collect replies for ~1.5s.
    static func discover(timeout: TimeInterval = 1.6, completion: @escaping ([DiscoveredLanDevice]) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            var found: [String: DiscoveredLanDevice] = [:]
            let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else {
                DispatchQueue.main.async { completion([]) }
                return
            }
            defer { close(fd) }

            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 0, tv_usec: 300_000)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            var bcast = sockaddr_in()
            bcast.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            bcast.sin_family = sa_family_t(AF_INET)
            bcast.sin_port = CompanionProtocol.lanUdpPort.bigEndian
            bcast.sin_addr.s_addr = INADDR_BROADCAST

            let probe = Array("GPRO_DISCOVER".utf8)
            for _ in 0..<2 {
                withUnsafePointer(to: &bcast) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        _ = sendto(fd, probe, probe.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                Thread.sleep(forTimeInterval: 0.1)
            }

            let deadline = Date().addingTimeInterval(timeout)
            var buf = [UInt8](repeating: 0, count: 512)
            while Date() < deadline {
                var from = sockaddr_in()
                var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &from) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        recvfrom(fd, &buf, buf.count, 0, sa, &fromLen)
                    }
                }
                if n <= 0 { continue }
                guard let text = String(bytes: buf[0..<n], encoding: .utf8) else { continue }
                let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                // Format: GPRO_HERE <port> <model...>
                let tokens = trimmed.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
                guard tokens.count >= 2, tokens[0] == "GPRO_HERE" else { continue }
                let portVal = Int(tokens[1]) ?? Int(CompanionProtocol.lanTcpPort)
                let model = tokens.count >= 3 ? String(tokens[2]) : "Redmi 显示器"
                var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                var addr = from.sin_addr
                if inet_ntop(AF_INET, &addr, &ipBuf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: ipBuf)
                    found[ip] = DiscoveredLanDevice(ip: ip, port: portVal, model: model)
                }
            }

            let list = found.values.sorted(by: { $0.ip < $1.ip })
            DispatchQueue.main.async { completion(list) }
        }
    }

    /// Scan local IPv4 /24 subnets for devices with ADB port 5555 open.
    static func scanAdbDevices(timeoutMs: Int32 = 350, completion: @escaping ([String]) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            var prefixes = Set<String>()
            var selfIps = Set<String>()
            var ifaddr: UnsafeMutablePointer<ifaddrs>?
            if getifaddrs(&ifaddr) == 0, let first = ifaddr {
                defer { freeifaddrs(first) }
                var ptr: UnsafeMutablePointer<ifaddrs>? = first
                while let cur = ptr {
                    let flags = Int32(cur.pointee.ifa_flags)
                    let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
                    let isLoopback = (flags & IFF_LOOPBACK) != 0
                    if isUp && !isLoopback, let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                        var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                            let ip = String(cString: buf)
                            let octets = ip.split(separator: ".")
                            if octets.count == 4 && octets[0] != "169" {
                                selfIps.insert(ip)
                                prefixes.insert("\(octets[0]).\(octets[1]).\(octets[2])")
                            }
                        }
                    }
                    ptr = cur.pointee.ifa_next
                }
            }

            var targets: [String] = []
            for p in prefixes.sorted() {
                for host in 1...254 {
                    let ip = "\(p).\(host)"
                    if !selfIps.contains(ip) { targets.append(ip) }
                }
            }

            let lock = NSLock()
            var hits: [String] = []
            let sem = DispatchSemaphore(value: 64)
            let group = DispatchGroup()

            for ip in targets {
                sem.wait()
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer {
                        sem.signal()
                        group.leave()
                    }
                    let fd = socket(AF_INET, SOCK_STREAM, 0)
                    guard fd >= 0 else { return }
                    defer { close(fd) }

                    let fl = fcntl(fd, F_GETFL, 0)
                    _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK)

                    var addr = sockaddr_in()
                    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    addr.sin_family = sa_family_t(AF_INET)
                    addr.sin_port = UInt16(5555).bigEndian
                    guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return }

                    let rc = withUnsafePointer(to: &addr) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                    if rc == 0 {
                        lock.lock(); hits.append("\(ip):5555"); lock.unlock()
                        return
                    }
                    guard errno == EINPROGRESS else { return }
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    if poll(&pfd, 1, timeoutMs) > 0 && (pfd.revents & Int16(POLLOUT)) != 0 {
                        var soErr: Int32 = 0
                        var len = socklen_t(MemoryLayout<Int32>.size)
                        if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0 {
                            lock.lock(); hits.append("\(ip):5555"); lock.unlock()
                        }
                    }
                }
            }

            group.wait()
            let sorted = hits.sorted()
            DispatchQueue.main.async { completion(sorted) }
        }
    }
}
