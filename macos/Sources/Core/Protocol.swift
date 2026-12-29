import CryptoKit
import Foundation
import Security

enum CompanionProtocol {
    static let serviceUUID = "7E3A0001-9B4C-4F12-A8D5-6C1E2B3A4D00"
    static let commandUUID = "7E3A0002-9B4C-4F12-A8D5-6C1E2B3A4D00"
    static let responseUUID = "7E3A0003-9B4C-4F12-A8D5-6C1E2B3A4D00"
    static let lanTcpPort: UInt16 = 27892
    static let lanUdpPort: UInt16 = 27893
    static let maxLineBytes = 8192

    enum CommandName: String, Equatable {
        case auth = "AUTH"
        case state = "STATE"
        case fullState = "FULLSTATE"
        case source = "SOURCE"
        case volume = "VOLUME"
        case mute = "MUTE"
        case backlight = "BACKLIGHT"
        case set = "SET"
        case colorGains = "COLORGAINS"
        case light = "LIGHT"
        case atmos = "ATMOS"
        case key = "KEY"
        case resetPic = "RESETPIC"
        case preset = "PRESET"
        case ping = "PING"
    }

    enum Command {
        case authChallenge(String)
        case authProof(String, String)
        case state
        case fullState
        case source(Int)
        case volume(Int)
        case mute
        case backlight(Int)
        case set(String, Int)
        case colorGains(Int, Int, Int)
        case light(Int, Int, Int, Int)
        case atmos(Int, Int)
        case key(String)
        case resetPic
        case preset(String)
        case ping

        var name: CommandName {
            switch self {
            case .authChallenge, .authProof: return .auth
            case .state: return .state
            case .fullState: return .fullState
            case .source: return .source
            case .volume: return .volume
            case .mute: return .mute
            case .backlight: return .backlight
            case .set: return .set
            case .colorGains: return .colorGains
            case .light: return .light
            case .atmos: return .atmos
            case .key: return .key
            case .resetPic: return .resetPic
            case .preset: return .preset
            case .ping: return .ping
            }
        }

        func encodeLine() -> String? {
            switch self {
            case .authChallenge(let nonce):
                guard CompanionProtocol.isHex(nonce, bytes: 16) else { return nil }
                return "AUTH2 \(nonce.lowercased())\n"
            case .authProof(let nonce, let proof):
                guard CompanionProtocol.isHex(nonce, bytes: 16),
                      CompanionProtocol.isHex(proof, bytes: 32) else { return nil }
                return "AUTH2 \(nonce.lowercased()) \(proof.lowercased())\n"
            case .state: return "STATE\n"
            case .fullState: return "FULLSTATE\n"
            case .source(let id):
                guard SourceItem.isValid(id) else { return nil }
                return "SOURCE \(id)\n"
            case .volume(let v): return "VOLUME \(max(0, min(100, v)))\n"
            case .mute: return "MUTE\n"
            case .backlight(let v): return "BACKLIGHT \(max(1, min(100, v)))\n"
            case .set(let k, let v):
                guard !k.isEmpty, !k.contains(" "), !k.contains("\n") else { return nil }
                return "SET \(k) \(v)\n"
            case .colorGains(let r, let g, let b):
                return "COLORGAINS \(r) \(g) \(b)\n"
            case .light(let m, let br, let t, let c):
                return "LIGHT \(m) \(br) \(t) \(c)\n"
            case .atmos(let m, let c):
                guard (0...5).contains(m), (0...11).contains(c) else { return nil }
                return "ATMOS \(m) \(c)\n"
            case .key(let kc):
                guard !kc.isEmpty, !kc.contains(" "), !kc.contains("\n") else { return nil }
                return "KEY \(kc)\n"
            case .resetPic: return "RESETPIC\n"
            case .preset(let json):
                guard !json.isEmpty, !json.contains("\n") else { return nil }
                return "PRESET \(json)\n"
            case .ping: return "PING\n"
            }
        }

        func encodeData() -> Data? {
            encodeLine()?.data(using: .utf8)
        }
    }

    static func isValidToken(_ token: String) -> Bool {
        let utf8 = Array(token.utf8)
        return !utf8.isEmpty && utf8.count <= 113 &&
            !utf8.contains(where: { $0 < 0x20 || $0 == 0x7F })
    }

    static func isHex(_ value: String, bytes: Int) -> Bool {
        guard value.utf8.count == bytes * 2 else { return false }
        for byte in value.utf8 {
            let isDigit = byte >= 0x30 && byte <= 0x39
            let isUpper = byte >= 0x41 && byte <= 0x46
            let isLower = byte >= 0x61 && byte <= 0x66
            if !isDigit && !isUpper && !isLower { return false }
        }
        return true
    }

    static func randomNonceHex(byteCount: Int = 16) -> String? {
        guard byteCount > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: byteCount)
        guard SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes) == errSecSuccess else { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func authProofHex(token: String, label: String,
                                     clientNonceHex: String, serverNonceHex: String) -> String? {
        let clientNonce = clientNonceHex.lowercased()
        let serverNonce = serverNonceHex.lowercased()
        guard isHex(clientNonce, bytes: 16), isHex(serverNonce, bytes: 16) else { return nil }
        let key = SymmetricKey(data: Data(token.utf8))
        let message = Data("\(label)|\(clientNonce)|\(serverNonce)".utf8)
        let code = HMAC<SHA256>.authenticationCode(for: message, using: key)
        return code.map { String(format: "%02x", $0) }.joined()
    }

    static func serverAuthProofHex(token: String, clientNonceHex: String, serverNonceHex: String) -> String? {
        authProofHex(token: token, label: "GPRO-AUTH-S", clientNonceHex: clientNonceHex, serverNonceHex: serverNonceHex)
    }

    static func clientAuthProofHex(token: String, clientNonceHex: String, serverNonceHex: String) -> String? {
        authProofHex(token: token, label: "GPRO-AUTH-C", clientNonceHex: clientNonceHex, serverNonceHex: serverNonceHex)
    }

    static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let left = Array(a.utf8)
        let right = Array(b.utf8)
        guard left.count == right.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<left.count { diff |= left[i] ^ right[i] }
        return diff == 0
    }

    struct Response: Equatable {
        var ok: Bool = false
        var cmd: CommandName = .state
        var error: String?

        var source: Int?
        var volume: Int?
        var volumeMax: Int?
        var backlight: Int?
        var muted: Bool?
        var screenOff: Bool?
        var isHdr: Bool?
        var pictureMode: Int?
        var pictureScenario: Int?
        var localDimming: Int?

        var lightSensor: Int?
        var blackLevel: Int?
        var contrast: Int?
        var saturation: Int?
        var hue: Int?
        var sharpness: Int?
        var colorTemp: Int?
        var redGain: Int?
        var greenGain: Int?
        var blueGain: Int?
        var hdrToneMapping: Int?
        var dynamicDefinition: Int?
        var memc: Int?
        var responseTime: Int?
        var gamut: Int?
        var freesync: Int?
        var mode320: Int?
        var crosshair: Int?
        var dynamicCrosshair: Int?
        var sniperScope: Int?
        var sniperNight: Int?
        var fpsCounter: Int?
        var fpsCounterLegacy: Int?
        var stopwatch: Int?
        var gameTimer: Int?
        var blackStretch: Int?
        var lightMode: Int?
        var lightBrightness: Int?
        var lightTemp: Int?
        var lightColor: Int?
        var backLightMode: Int?
        var backLightColor: Int?
        var soundOutput: Int?
        var appliedCount: Int?

        var productModel: String?
        var deviceCode: String?
        var marketName: String?
        var modelId: String?
        var authNonce: String?
        var authProof: String?

        static func decode(_ line: String) -> Response? {
            guard let data = line.data(using: .utf8),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let ok = obj["ok"] as? Bool,
                  let cmdRaw = obj["cmd"] as? String,
                  let cmd = CommandName(rawValue: cmdRaw) else {
                return nil
            }
            var r = Response(ok: ok, cmd: cmd, error: (obj["err"] as? String) ?? (obj["error"] as? String))
            func intVal(_ k: String) -> Int? { (obj[k] as? NSNumber)?.intValue }
            func boolVal(_ k: String) -> Bool? { obj[k] as? Bool }
            func strVal(_ k: String) -> String? { obj[k] as? String }

            r.source = intVal("source")
            r.volume = intVal("volume")
            r.volumeMax = intVal("volumeMax")
            r.backlight = intVal("backlight")
            r.muted = boolVal("muted")
            r.screenOff = boolVal("screenOff")
            r.isHdr = boolVal("isHdr")
            r.pictureMode = intVal("pictureMode")
            r.pictureScenario = intVal("pictureScenario")
            r.localDimming = intVal("localDimming")
            r.lightSensor = intVal("lightSensor")
            r.blackLevel = intVal("blackLevel")
            r.contrast = intVal("contrast")
            r.saturation = intVal("saturation")
            r.hue = intVal("hue")
            r.sharpness = intVal("sharpness")
            r.colorTemp = intVal("colorTemp")
            r.redGain = intVal("redGain")
            r.greenGain = intVal("greenGain")
            r.blueGain = intVal("blueGain")
            r.hdrToneMapping = intVal("hdrToneMapping")
            r.dynamicDefinition = intVal("dynamicDefinition")
            r.memc = intVal("memc")
            r.responseTime = intVal("responseTime")
            r.gamut = intVal("gamut")
            r.freesync = intVal("freesync")
            r.mode320 = intVal("mode320")
            r.crosshair = intVal("crosshair")
            r.dynamicCrosshair = intVal("dynamicCrosshair")
            r.sniperScope = intVal("sniperScope")
            r.sniperNight = intVal("sniperNight")
            r.fpsCounter = intVal("fpsCounter")
            r.fpsCounterLegacy = intVal("fpsCounterLegacy")
            r.stopwatch = intVal("stopwatch")
            r.gameTimer = intVal("gameTimer")
            r.blackStretch = intVal("blackStretch")
            r.lightMode = intVal("lightMode")
            r.lightBrightness = intVal("lightBrightness")
            r.lightTemp = intVal("lightTemp")
            r.lightColor = intVal("lightColor")
            r.backLightMode = intVal("backLightMode")
            r.backLightColor = intVal("backLightColor")
            r.soundOutput = intVal("soundOutput")
            r.appliedCount = intVal("applied")
            r.productModel = strVal("productModel")
            r.deviceCode = strVal("deviceCode")
            r.marketName = strVal("marketName")
            r.modelId = strVal("modelId")
            r.authNonce = strVal("nonce")
            r.authProof = strVal("proof")
            return r
        }

        func apply(to s: inout MonitorState) {
            if let v = source { s.source = v }
            if let v = backlight { s.backlight = v }
            if let v = volume { s.volume = v }
            if let v = volumeMax { s.volumeMax = v }
            if let v = muted { s.muted = v }
            if let v = screenOff { s.screenOff = v }
            if let v = isHdr { s.monitorHdr = v }
            if let v = pictureMode { s.pictureMode = v }
            if let v = pictureScenario { s.pictureScenario = v }
            if let v = localDimming { s.localDimming = v }
            if let v = lightSensor { s.lightSensor = v }
            if let v = blackLevel { s.blackLevel = v }
            if let v = contrast { s.contrast = v }
            if let v = saturation { s.saturation = v }
            if let v = hue { s.hue = v }
            if let v = sharpness { s.sharpness = v }
            if let v = colorTemp { s.colorTemp = v }
            if let v = redGain { s.redGain = v }
            if let v = greenGain { s.greenGain = v }
            if let v = blueGain { s.blueGain = v }
            if let v = hdrToneMapping { s.hdrToneMapping = v }
            if let v = dynamicDefinition { s.dynamicDefinition = v }
            if let v = memc { s.memc = v }
            if let v = responseTime { s.responseTime = v }
            if let v = gamut { s.gamut = v }
            if let v = freesync { s.freesync = v }
            if let v = mode320 { s.mode320 = v }
            if let v = crosshair { s.crosshair = v }
            if let v = dynamicCrosshair { s.dynamicCrosshair = v }
            if let v = sniperScope { s.sniperScope = v }
            if let v = sniperNight { s.sniperNight = v }
            if let v = fpsCounter { s.fpsCounter = v }
            if let v = fpsCounterLegacy { s.fpsCounterLegacy = v }
            if let v = stopwatch { s.stopwatch = v }
            if let v = gameTimer { s.gameTimer = v }
            if let v = blackStretch { s.blackStretch = v }
            if let v = lightMode { s.lightMode = v }
            if let v = lightBrightness { s.lightBrightness = v }
            if let v = lightTemp { s.lightTemp = v }
            if let v = lightColor { s.lightColor = v }
            if let v = backLightMode { s.backLightMode = v }
            if let v = backLightColor { s.backLightColor = v }
            if let v = soundOutput { s.soundOutput = v }
            if cmd == .fullState && ok { s.fullStateLoaded = true }
        }
    }

    struct LineBuffer {
        private var pending = Data()

        mutating func append(_ chunk: Data) -> [String] {
            var out: [String] = []
            for byte in chunk {
                if byte == 0x0A {
                    if let line = String(data: pending, encoding: .utf8) {
                        out.append(line.trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                    pending.removeAll(keepingCapacity: true)
                } else if pending.count < CompanionProtocol.maxLineBytes {
                    pending.append(byte)
                }
            }
            return out
        }

        mutating func reset() {
            pending.removeAll()
        }
    }
}
