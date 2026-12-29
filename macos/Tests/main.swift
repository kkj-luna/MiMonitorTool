import Foundation

var passed = 0
func check(_ cond: Bool, _ msg: String, file: String = #file, line: Int = #line) {
    if !cond {
        fputs("FAIL [\(file):\(line)]: \(msg)\n", stderr)
        exit(1)
    }
    passed += 1
}

// 1. Model detection & EDID priority
check(MonitorModel.detect(edidProductCode: "XMI300A") == .redmiGPro32U_2026, "XMI300A -> 32U 2026")
check(MonitorModel.detect(reportedModelId: "27u_2025", edidProductCode: "XMI300A") == .redmiGPro32U_2026, "EDID overrides stale modelId")
check(MonitorModel.detect(edidProductCode: "XMI3009") == .redmiGPro27U_2026, "XMI3009 -> 27U 2026")
check(MonitorModel.detect(edidProductCode: "XMI27B3") == .redmiGPro27U_2025, "XMI27B3 -> 27U 2025")
check(MonitorModel.detect(androidMarketName: "REDMI显示器G Pro 32U") == .redmiGPro32U_2026, "marketName 32U")
check(MonitorModel.detect() == .auto, "empty -> auto")

check(!MonitorModel.redmiGPro27U_2025.capabilities.hasUsbC, "27U 2025 has no USB-C")
check(!MonitorModel.redmiGPro27U_2025.capabilities.hasEarc, "27U 2025 has no eARC")
check(!MonitorModel.redmiGPro27U_2025.capabilities.hasGameTimer, "27U 2025 has no game timer")
check(!MonitorModel.redmiGPro27U_2025.capabilities.hasStopwatch, "27U 2025 has no stopwatch")
check(MonitorModel.redmiGPro27U_2025.capabilities.fpsBinaryOnly, "27U 2025 uses binary FPS")
check(MonitorModel.redmiGPro27U_2025.capabilities.hasBackRgbLight, "27U 2025 uses back RGB light")
check(!MonitorModel.redmiGPro27U_2025.capabilities.hasDynamicDefinition, "27U 2025 has no dynamic definition")
check(!MonitorModel.redmiGPro27U_2025.capabilities.hasBlackStretch, "27U 2025 has no blackStretch")
check(MonitorModel.redmiGPro27U_2026.capabilities.hasUsbC, "27U 2026 has USB-C")
check(MonitorModel.redmiGPro27U_2026.capabilities.hasDynamicDefinition, "27U 2026 has dynamic definition")
check(MonitorModel.redmiGPro27U_2026.capabilities.hasBlackStretch, "27U 2026 has blackStretch")
check(!MonitorModel.redmiGPro27U_2026.capabilities.hasBackRgbLight, "27U 2026 uses bottom screen light")
check(MonitorModel.redmiGPro32U_2026.capabilities.hasEarc, "32U 2026 has eARC")
check(MonitorModel.redmiGPro32U_2026.capabilities.hasBlackStretch, "32U 2026 has blackStretch")

check(MonitorMappings.hdrToneUiToMtk(0) == 5, "HDR tone HGIG -> 5")
check(MonitorMappings.hdrToneUiToMtk(1) == 0, "HDR tone 层次 -> 0")
check(MonitorMappings.hdrToneUiToMtk(2) == 2, "HDR tone 动态 -> 2")
check(MonitorMappings.hdrToneUiToMtk(3) == 1, "HDR tone 明亮 -> 1")

// 2. Endpoint normalization
check(Config.normalizeLan("192.168.1.100") == "192.168.1.100:27892", "normalizeLan default port")
check(Config.normalizeLan("192.168.1.100:27892") == "192.168.1.100:27892", "normalizeLan explicit port")
check(Config.normalizeAdb("192.168.1.100") == "192.168.1.100:5555", "normalizeAdb default port")
check(Config.normalizeLan("bad-host") == nil, "invalid IP rejected")

// 3. Protocol encode / decode & LineBuffer
check(CompanionProtocol.isValidToken("ABC1234567"), "token validator accepts token")
check(!CompanionProtocol.isValidToken("bad\ntoken"), "token validator rejects newline")
let testClientNonce = "00112233445566778899aabbccddeeff"
let testServerNonce = "ffeeddccbbaa99887766554433221100"
check(CompanionProtocol.Command.authChallenge(testClientNonce).encodeLine() == "AUTH2 \(testClientNonce)\n", "auth challenge encode")
check(CompanionProtocol.Command.authChallenge("bad").encodeLine() == nil, "auth challenge rejects invalid nonce")
let testClientProof = CompanionProtocol.clientAuthProofHex(
    token: "ABC1234567", clientNonceHex: testClientNonce, serverNonceHex: testServerNonce)!
check(testClientProof.count == 64, "client proof is 64 hex chars")
check(CompanionProtocol.Command.authProof(testClientNonce, testClientProof).encodeLine() ==
      "AUTH2 \(testClientNonce) \(testClientProof)\n", "auth proof encode")
check(CompanionProtocol.serverAuthProofHex(
    token: "ABC1234567", clientNonceHex: testClientNonce, serverNonceHex: testServerNonce) != testClientProof,
    "server and client proofs are domain-separated")
check(CompanionProtocol.constantTimeEqual("abcd", "abcd"), "constant time equal")
check(!CompanionProtocol.constantTimeEqual("abcd", "abce"), "constant time differs")
check(CompanionProtocol.Command.source(29).encodeLine() == "SOURCE 29\n", "source encode")
check(CompanionProtocol.Command.source(99).encodeLine() == nil, "invalid source rejected")
check(CompanionProtocol.Command.atmos(1, 11).encodeLine() == "ATMOS 1 11\n", "atmos encode")
check(CompanionProtocol.Command.atmos(6, 0).encodeLine() == nil, "invalid atmos mode rejected")
check(CompanionProtocol.Command.atmos(1, 12).encodeLine() == nil, "invalid atmos color rejected")

var buf = CompanionProtocol.LineBuffer()
let sample = "{\"ok\":true,\"cmd\":\"FULLSTATE\",\"source\":29,\"backlight\":78,\"volume\":34,\"soundOutput\":8,\"productModel\":\"MiTV-MFFU1\",\"fpsCounterLegacy\":1,\"backLightMode\":5,\"backLightColor\":11,\"blackStretch\":3}\n"
let lines = buf.append(Data(sample.utf8))
check(lines.count == 1, "line buffer splits newline")
if let resp = CompanionProtocol.Response.decode(lines[0]) {
    check(resp.ok && resp.cmd == .fullState, "decoded ok & cmd")
    check(resp.source == 29 && resp.backlight == 78 && resp.soundOutput == 8, "decoded fields")
    check(resp.productModel == "MiTV-MFFU1", "decoded productModel")
    check(resp.fpsCounterLegacy == 1 && resp.backLightMode == 5 && resp.backLightColor == 11, "decoded 25-model fields")
    check(resp.blackStretch == 3, "decoded blackStretch")
    var state = MonitorState()
    resp.apply(to: &state)
    check(state.fullStateLoaded && state.backlight == 78 && state.soundOutput == 8, "apply to state")
    check(state.fpsCounterLegacy == 1 && state.backLightMode == 5 && state.backLightColor == 11 && state.blackStretch == 3, "apply model fields")
} else {
    check(false, "failed to decode FULLSTATE")
}

// 4. PresetStore
let store = PresetStore()
check(store.presets.count == 4, "4 built-in presets")
if let cinema = store.find(id: "cinema") {
    check(cinema.systemHdrAction == .forceHdr, "cinema defaults to forceHdr")
    let payload = cinema.composePayload(isHdr: true)
    check(payload["picture_mode"] == 15 && payload["local_dimming"] == 3, "cinema HDR slot")
} else {
    check(false, "cinema preset missing")
}

// Cross-platform preset schema: decode Windows v1 fields and emit canonical v2 fields
let windowsPresetJSON = """
{
  "version": 1,
  "activePresetId": "office",
  "presets": [{
    "id": "office",
    "name": "Windows Office",
    "icon": "E7F4",
    "showInQuickPanel": true,
    "systemHdr": 2,
    "options": {"picture": true, "displaySync": true, "gameTools": false, "screenLight": false, "audio": false, "inputSource": false},
    "hotkey": {"modifiers": 3, "vk": 49},
    "sdrPopulated": true,
    "sdrPicture": {"backlight": 45, "picture_mode": 14},
    "hdrPopulated": true,
    "hdrPicture": {"backlight": 70, "picture_mode": 18},
    "shared": {"crosshair": 1}
  }]
}
""".data(using: .utf8)!
if let windowsDoc = try? JSONDecoder().decode(PresetStore.FileDocument.self, from: windowsPresetJSON),
   let windowsOffice = windowsDoc.presets.first(where: { $0.id == "office" }) {
    check(windowsOffice.systemHdrAction == .forceHdr, "decode Windows int systemHdr")
    check(windowsOffice.sdr["backlight"] == 45, "decode Windows sdr slot")
    check(windowsOffice.hdr["picture_mode"] == 18, "decode Windows hdr slot")
    check(windowsOffice.shared["crosshair"] == 1, "decode Windows shared values")
} else {
    check(false, "failed to decode Windows preset JSON")
}
let macPreset = PresetGroup(
    id: "office", name: "Mac Office", systemHdr: "sdr",
    sdr: ["backlight": 45], hdr: ["backlight": 70], shared: ["crosshair": 1]
)
if let encoded = try? JSONEncoder().encode(macPreset),
   let encodedText = String(data: encoded, encoding: .utf8) {
    check(encodedText.contains("\"sdr\""), "encode canonical sdr field")
    check(encodedText.contains("\"hdr\""), "encode canonical hdr field")
    check(encodedText.contains("\"systemHdr\":\"sdr\""), "encode canonical systemHdr string")
} else {
    check(false, "failed to encode macOS preset")
}

// 5. VolumeKeyPolicy & Accelerator
var policy = VolumeKeyPolicy()
let upDown = VolumeKeyEvent(keyCode: VolumeKeyPolicy.keySoundUp, state: .down, isRepeat: false, modifiers: [])
check(policy.decide(event: upDown, shouldCapture: true) == .consume(VolumeKeyAction(key: .up, isRepeat: false)), "capture volume up")
let optUp = VolumeKeyEvent(keyCode: VolumeKeyPolicy.keySoundUp, state: .down, isRepeat: false, modifiers: [.option])
check(policy.decide(event: optUp, shouldCapture: true) == .passThroughStrippingOption, "option bypasses capture")

// Option-for-monitor reversed mode
var revPolicy = VolumeKeyPolicy()
check(revPolicy.decide(event: upDown, shouldCapture: true, mode: .optionForMonitor) == .passThrough, "plain volume passes through in optionForMonitor")
check(revPolicy.decide(event: optUp, shouldCapture: true, mode: .optionForMonitor) == .consume(VolumeKeyAction(key: .up, isRepeat: false)), "option+volume captured in optionForMonitor")
let upUp = VolumeKeyEvent(keyCode: VolumeKeyPolicy.keySoundUp, state: .up, isRepeat: false, modifiers: [])
check(revPolicy.decide(event: upUp, shouldCapture: true, mode: .optionForMonitor) == .consume(nil), "paired key-up consumed in optionForMonitor")

var acc = VolumeStepAccelerator()
check(acc.nextStep(direction: 1, isRepeat: false, now: 1.0) == 1, "step 1")
check(acc.nextStep(direction: 1, isRepeat: false, now: 1.1) == 1, "step 2")
check(acc.nextStep(direction: 1, isRepeat: false, now: 1.2) == 2, "step 3 accelerates")

// 6. SemVer & UpdateChecker
check(SemVer.isNewer(current: "1.2.1", candidate: "1.2.2"), "1.2.2 > 1.2.1")
check(SemVer.isNewer(current: "1.2.2-beta.1", candidate: "1.2.2"), "stable > beta")
check(!SemVer.isNewer(current: "1.2.2-beta.1", candidate: "1.2.1"), "beta not downgraded to older stable")
check(!SemVer.isNewer(current: "1.2.2", candidate: "1.2.2-beta.1"), "stable not downgraded to beta")
check(SemVer.isNewer(current: "1.2.2-beta.2", candidate: "1.2.2-beta.10"), "numeric prerelease ordering")

let sampleReleaseJSON = """
{
  "tag_name": "v1.2.2",
  "name": "GProControl v1.2.2",
  "html_url": "https://github.com/lingjiameng/MiMonitorTool/releases/tag/v1.2.2",
  "prerelease": false,
  "draft": false
}
""".data(using: .utf8)!
if let parsedRel = UpdateChecker.parseReleaseJSON(sampleReleaseJSON) {
    check(parsedRel.version == "1.2.2", "parsed release version")
    check(!parsedRel.prerelease && !parsedRel.draft, "release is stable")
    check(parsedRel.htmlUrl == "https://github.com/lingjiameng/MiMonitorTool/releases/tag/v1.2.2", "parsed release url")
} else {
    check(false, "failed to parse GitHub release JSON")
}

print("ALL MACOS CORE TESTS PASSED (\(passed) assertions)")
