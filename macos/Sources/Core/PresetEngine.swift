import Foundation

enum SystemHdrAction: String, Codable, CaseIterable, Identifiable {
    case unchanged = "unchanged"
    case forceSdr = "sdr"
    case forceHdr = "hdr"

    var id: String { rawValue }
    var label: String {
        switch self {
        case .unchanged: return "保持不变"
        case .forceSdr: return "关闭系统 HDR（切回 SDR）"
        case .forceHdr: return "开启系统 HDR"
        }
    }
}

struct PresetGroup: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var systemHdr: String = "unchanged"
    var sdr: [String: Int] = [:]
    var hdr: [String: Int] = [:]
    var shared: [String: Int] = [:]

    private enum CodingKeys: String, CodingKey {
        case id, name, systemHdr, sdr, hdr, shared
        case sdrPopulated, sdrPicture, hdrPopulated, hdrPicture
    }

    init(id: String, name: String, systemHdr: String = "unchanged",
         sdr: [String: Int] = [:], hdr: [String: Int] = [:], shared: [String: Int] = [:]) {
        self.id = id
        self.name = name
        self.systemHdr = systemHdr
        self.sdr = sdr
        self.hdr = hdr
        self.shared = shared
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        if let raw = try? container.decode(String.self, forKey: .systemHdr) {
            systemHdr = raw
        } else if let numeric = try? container.decode(Int.self, forKey: .systemHdr) {
            switch numeric {
            case 1: systemHdr = "sdr"
            case 2: systemHdr = "hdr"
            default: systemHdr = "unchanged"
            }
        } else {
            systemHdr = "unchanged"
        }

        func decodeSlot(canonical: CodingKeys, populated: CodingKeys, legacyPicture: CodingKeys) -> [String: Int] {
            if let isPopulated = try? container.decode(Bool.self, forKey: populated) {
                guard isPopulated else { return [:] }
                if let values = try? container.decode([String: Int].self, forKey: legacyPicture) {
                    return values
                }
                return [:]
            }
            if let values = try? container.decode([String: Int].self, forKey: canonical) {
                return values
            }
            if let values = try? container.decode([String: Int].self, forKey: legacyPicture) {
                return values
            }
            return [:]
        }
        sdr = decodeSlot(canonical: .sdr, populated: .sdrPopulated, legacyPicture: .sdrPicture)
        hdr = decodeSlot(canonical: .hdr, populated: .hdrPopulated, legacyPicture: .hdrPicture)
        shared = (try? container.decode([String: Int].self, forKey: .shared)) ?? [:]
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(systemHdr, forKey: .systemHdr)
        try container.encode(sdr, forKey: .sdr)
        try container.encode(hdr, forKey: .hdr)
        try container.encode(shared, forKey: .shared)
    }

    var systemHdrAction: SystemHdrAction {
        get { SystemHdrAction(rawValue: systemHdr) ?? .unchanged }
        set { systemHdr = newValue.rawValue }
    }

    func composePayload(isHdr: Bool) -> [String: Int] {
        var result = shared
        let slot = isHdr ? hdr : sdr
        for (k, v) in slot { result[k] = v }
        return result
    }

    func composePictureSlotPayload(isHdr: Bool) -> [String: Int] {
        isHdr ? hdr : sdr
    }
}

final class PresetStore {
    struct FileDocument: Codable {
        var version: Int = 2
        var activePresetId: String = ""
        var presets: [PresetGroup] = []
    }

    private(set) var presets: [PresetGroup] = []
    var activePresetId: String = ""

    init() {
        presets = Self.defaultPresets()
    }

    static func defaultPresets() -> [PresetGroup] {
        [
            PresetGroup(
                id: "office",
                name: "日常办公",
                systemHdr: "unchanged",
                sdr: [
                    "picture_mode": 14, "backlight": 45, "local_dimming": 0,
                    "color_temp": 1, "gamut": 3, "response_time": 2,
                ],
                hdr: [
                    "picture_mode": 18, "backlight": 60, "local_dimming": 2,
                    "color_temp": 1, "hdr_tone_mapping": 0,
                ],
                shared: ["crosshair": 0, "fps_counter": 0]
            ),
            PresetGroup(
                id: "fps",
                name: "FPS 竞技",
                systemHdr: "unchanged",
                sdr: [
                    "picture_mode": 10, "backlight": 85, "local_dimming": 0,
                    "color_temp": 1, "response_time": 3, "black_level": 56,
                ],
                hdr: [
                    "picture_mode": 13, "backlight": 100, "local_dimming": 2,
                    "response_time": 3, "hdr_tone_mapping": 1,
                ],
                shared: ["crosshair": 1, "fps_counter": 1]
            ),
            PresetGroup(
                id: "cinema",
                name: "HDR 影院",
                systemHdr: "hdr",
                sdr: [
                    "picture_mode": 12, "backlight": 75, "local_dimming": 3,
                    "color_temp": 2, "gamut": 6,
                ],
                hdr: [
                    "picture_mode": 15, "backlight": 100, "local_dimming": 3,
                    "color_temp": 2, "hdr_tone_mapping": 0,
                ],
                shared: ["crosshair": 0, "fps_counter": 0]
            ),
            PresetGroup(
                id: "night",
                name: "夜间护眼",
                systemHdr: "sdr",
                sdr: [
                    "picture_mode": 14, "backlight": 22, "local_dimming": 1,
                    "color_temp": 2, "gamut": 3,
                ],
                hdr: [
                    "picture_mode": 18, "backlight": 35, "local_dimming": 2,
                    "color_temp": 2,
                ],
                shared: ["crosshair": 0, "light_mode": 0, "light_brightness": 4, "light_temp": 2]
            ),
        ]
    }

    func load(from url: URL) {
        guard let data = try? Data(contentsOf: url) else {
            presets = Self.defaultPresets()
            return
        }
        guard let doc = try? JSONDecoder().decode(FileDocument.self, from: data),
              !doc.presets.isEmpty else {
            backupUnreadableFile(at: url)
            presets = Self.defaultPresets()
            return
        }
        presets = doc.presets
        activePresetId = doc.activePresetId
    }

    private func backupUnreadableFile(at url: URL) {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        let backupURL = url.deletingLastPathComponent()
            .appendingPathComponent(url.lastPathComponent + ".bak")
        if !fm.fileExists(atPath: backupURL.path) {
            try? fm.copyItem(at: url, to: backupURL)
        }
    }

    func save(to url: URL) {
        let doc = FileDocument(version: 2, activePresetId: activePresetId, presets: presets)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(doc) {
            try? data.write(to: url, options: .atomic)
        }
    }

    func find(id: String) -> PresetGroup? {
        presets.first(where: { $0.id == id })
    }

    func captureNew(name: String, from state: MonitorState) -> PresetGroup {
        let slot: [String: Int] = [
            "picture_mode": state.pictureMode,
            "backlight": state.backlight,
            "local_dimming": state.localDimming,
            "color_temp": state.colorTemp,
            "black_level": state.blackLevel,
            "contrast": state.contrast,
            "saturation": state.saturation,
            "sharpness": state.sharpness,
            "gamut": state.gamut,
            "response_time": state.responseTime,
        ]
        let shared: [String: Int] = [
            "crosshair": state.crosshair,
            "fps_counter": state.fpsCounter,
            "light_mode": state.lightMode,
            "light_brightness": state.lightBrightness,
            "light_temp": state.lightTemp,
            "light_color": state.lightColor,
            "sound_output": state.soundOutput,
        ]
        let group = PresetGroup(
            id: "custom_\(UUID().uuidString.lowercased())",
            name: name.isEmpty ? "自定义预设" : name,
            systemHdr: "unchanged",
            sdr: state.effectiveHdr ? [:] : slot,
            hdr: state.effectiveHdr ? slot : [:],
            shared: shared
        )
        presets.append(group)
        activePresetId = group.id
        return group
    }

    func delete(id: String) {
        presets.removeAll(where: { $0.id == id })
        if activePresetId == id { activePresetId = "" }
    }

    static func encodePayloadJson(_ payload: [String: Int]) -> String? {
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
              let str = String(data: data, encoding: .utf8) else { return nil }
        return str
    }
}
