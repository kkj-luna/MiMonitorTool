#include "BleProtocolCore.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <utility>

namespace
{
    constexpr uint32_t kSha256K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t Rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    std::array<uint8_t, 32> Sha256(std::string_view data)
    {
        uint32_t h[8] = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
        };
        std::string msg(data);
        uint64_t bitLen = static_cast<uint64_t>(data.size()) * 8u;
        msg.push_back(static_cast<char>(0x80));
        while (msg.size() % 64 != 56) msg.push_back('\0');
        for (int i = 7; i >= 0; --i)
            msg.push_back(static_cast<char>((bitLen >> (i * 8)) & 0xFFu));

        for (size_t offset = 0; offset < msg.size(); offset += 64)
        {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i)
            {
                w[i] = (static_cast<uint32_t>(static_cast<uint8_t>(msg[offset + i * 4])) << 24) |
                       (static_cast<uint32_t>(static_cast<uint8_t>(msg[offset + i * 4 + 1])) << 16) |
                       (static_cast<uint32_t>(static_cast<uint8_t>(msg[offset + i * 4 + 2])) << 8) |
                       static_cast<uint32_t>(static_cast<uint8_t>(msg[offset + i * 4 + 3]));
            }
            for (int i = 16; i < 64; ++i)
            {
                uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
            uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; ++i)
            {
                uint32_t s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
                uint32_t ch = (e & f) ^ (~e & g);
                uint32_t temp1 = hh + s1 + ch + kSha256K[i] + w[i];
                uint32_t s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = s0 + maj;
                hh = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 8; ++i)
        {
            out[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
            out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
        }
        return out;
    }

    std::array<uint8_t, 32> HmacSha256(std::string_view key, std::string_view message)
    {
        std::array<uint8_t, 64> block{};
        if (key.size() > block.size())
        {
            auto digest = Sha256(key);
            std::memcpy(block.data(), digest.data(), digest.size());
        }
        else if (!key.empty())
        {
            std::memcpy(block.data(), key.data(), key.size());
        }
        std::string inner(64, '\0');
        for (size_t i = 0; i < 64; ++i) inner[i] = static_cast<char>(block[i] ^ 0x36u);
        inner.append(message);
        auto innerHash = Sha256(inner);

        std::string outer(64, '\0');
        for (size_t i = 0; i < 64; ++i) outer[i] = static_cast<char>(block[i] ^ 0x5cu);
        outer.append(reinterpret_cast<char const*>(innerHash.data()), innerHash.size());
        return Sha256(outer);
    }

    std::string HexLower(uint8_t const* data, size_t size)
    {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.resize(size * 2);
        for (size_t i = 0; i < size; ++i)
        {
            out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
            out[i * 2 + 1] = kHex[data[i] & 0x0F];
        }
        return out;
    }

    bool NormalizeHex(std::string_view hex, size_t expectedBytes, std::string& out)
    {
        if (hex.size() != expectedBytes * 2) return false;
        out.resize(hex.size());
        for (size_t i = 0; i < hex.size(); ++i)
        {
            char c = hex[i];
            if (c >= '0' && c <= '9') out[i] = c;
            else if (c >= 'a' && c <= 'f') out[i] = c;
            else if (c >= 'A' && c <= 'F') out[i] = static_cast<char>(c - 'A' + 'a');
            else return false;
        }
        return true;
    }

    std::string AuthProofHex(std::string_view tokenUtf8, char const* label,
                             std::string_view clientNonceHex, std::string_view serverNonceHex)
    {
        std::string clientNonce, serverNonce;
        if (!NormalizeHex(clientNonceHex, 16, clientNonce)) return {};
        if (!NormalizeHex(serverNonceHex, 16, serverNonce)) return {};
        std::string message(label);
        message += "|";
        message += clientNonce;
        message += "|";
        message += serverNonce;
        auto mac = HmacSha256(tokenUtf8, message);
        return HexLower(mac.data(), mac.size());
    }

    constexpr std::string_view kCommandNames[] = {
        "AUTH", "STATE", "FULLSTATE", "SOURCE", "VOLUME", "MUTE", "BACKLIGHT",
        "SET", "COLORGAINS", "LIGHT", "ATMOS", "KEY", "RESETPIC", "PRESET", "PING"
    };

    bool IsSafeAsciiToken(std::string_view s)
    {
        if (s.empty()) return false;
        for (unsigned char c : s)
        {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    // Lightweight JSON key extractor for flat BLE replies
    std::optional<std::string_view> FindJsonRawValue(std::string_view json, std::string_view key)
    {
        std::string pattern = "\"";
        pattern += key;
        pattern += "\"";
        size_t pos = 0;
        while ((pos = json.find(pattern, pos)) != std::string_view::npos)
        {
            size_t after = pos + pattern.size();
            while (after < json.size() && std::isspace(static_cast<unsigned char>(json[after]))) ++after;
            if (after < json.size() && json[after] == ':')
            {
                ++after;
                while (after < json.size() && std::isspace(static_cast<unsigned char>(json[after]))) ++after;
                if (after >= json.size()) return std::nullopt;
                if (json[after] == '"')
                {
                    size_t end = after + 1;
                    while (end < json.size())
                    {
                        if (json[end] == '\\') { end += 2; continue; }
                        if (json[end] == '"') return json.substr(after, end - after + 1);
                        ++end;
                    }
                    return std::nullopt;
                }
                if (json[after] == '[' || json[after] == '{')
                {
                    int depth = 0;
                    size_t end = after;
                    bool inStr = false;
                    while (end < json.size())
                    {
                        char ch = json[end];
                        if (inStr)
                        {
                            if (ch == '\\') { end += 2; continue; }
                            if (ch == '"') inStr = false;
                        }
                        else
                        {
                            if (ch == '"') inStr = true;
                            else if (ch == '[' || ch == '{') ++depth;
                            else if (ch == ']' || ch == '}')
                            {
                                --depth;
                                if (depth == 0) return json.substr(after, end - after + 1);
                            }
                        }
                        ++end;
                    }
                    return std::nullopt;
                }
                size_t end = after;
                while (end < json.size() && json[end] != ',' && json[end] != '}' &&
                       !std::isspace(static_cast<unsigned char>(json[end])))
                {
                    ++end;
                }
                return json.substr(after, end - after);
            }
            pos = after;
        }
        return std::nullopt;
    }

    std::optional<std::string> ParseJsonString(std::string_view json, std::string_view key)
    {
        auto raw = FindJsonRawValue(json, key);
        if (!raw || raw->size() < 2 || raw->front() != '"' || raw->back() != '"') return std::nullopt;
        return std::string(raw->substr(1, raw->size() - 2));
    }

    std::optional<bool> ParseJsonBool(std::string_view json, std::string_view key)
    {
        auto raw = FindJsonRawValue(json, key);
        if (!raw) return std::nullopt;
        if (*raw == "true") return true;
        if (*raw == "false") return false;
        return std::nullopt;
    }

    std::optional<int> ParseJsonInt(std::string_view json, std::string_view key, int lo, int hi)
    {
        auto raw = FindJsonRawValue(json, key);
        if (!raw || raw->empty() || *raw == "null") return std::nullopt;
        size_t i = ((*raw)[0] == '-') ? 1 : 0;
        if (i >= raw->size()) return std::nullopt;
        for (; i < raw->size(); ++i)
            if (!std::isdigit(static_cast<unsigned char>((*raw)[i]))) return std::nullopt;
        try
        {
            long long v = std::stoll(std::string(*raw));
            if (v < lo || v > hi) return std::nullopt;
            return static_cast<int>(v);
        }
        catch (...)
        {
            return std::nullopt;
        }
    }
}

wchar_t const* Ble::StatusText(Status status, bool isLan)
{
    if (isLan)
    {
        switch (status)
        {
        case Status::Unavailable: return L"局域网不可用";
        case Status::PoweredOff: return L"网络已断开";
        case Status::PermissionDenied: return L"网络权限受限";
        case Status::Scanning: return L"正在发现显示器";
        case Status::Connecting: return L"正在连接局域网";
        case Status::Authenticating: return L"正在验证 Token";
        case Status::Ready: return L"局域网已连接";
        case Status::Retrying: return L"等待局域网重连";
        case Status::AuthFailed: return L"Token 验证失败";
        case Status::InvalidToken: return L"Token 格式无效";
        default: return L"等待局域网连接";
        }
    }
    switch (status)
    {
    case Status::Unavailable: return L"蓝牙不可用";
    case Status::PoweredOff: return L"蓝牙已关闭";
    case Status::PermissionDenied: return L"未授权蓝牙访问";
    case Status::Scanning: return L"正在搜索显示器";
    case Status::Connecting: return L"正在连接显示器";
    case Status::Authenticating: return L"正在验证 Token";
    case Status::Ready: return L"蓝牙已连接";
    case Status::Retrying: return L"等待蓝牙重连";
    case Status::AuthFailed: return L"蓝牙 Token 验证失败";
    case Status::InvalidToken: return L"蓝牙 Token 格式无效";
    default: return L"等待蓝牙";
    }
}

std::wstring Ble::Detail(Status status, Error error, Command command, bool isLan)
{
    if (error == Error::Unsupported) return isLan ? L"显示器不支持此操作" : L"显示器不支持此蓝牙操作";
    if (error == Error::Unfinished) return isLan ? L"指令未完成" : L"蓝牙指令未完成";
    auto idx = static_cast<size_t>(command);
    auto name = idx < std::size(kCommandNames) ? kCommandNames[idx] : std::string_view("CMD");
    std::wstring wide(name.begin(), name.end());
    if (error == Error::NotApplied) return L"显示器未应用 " + wide;
    if (error == Error::Failed) return (isLan ? L"指令失败（" : L"蓝牙指令失败（") + wide + L"）";
    return StatusText(status, isLan);
}

bool Ble::IsValidTokenUtf8(std::string_view tokenUtf8)
{
    if (tokenUtf8.empty() || tokenUtf8.size() > 113) return false;
    for (unsigned char c : tokenUtf8)
        if (c < 32 || c == 127) return false;
    return true;
}

std::optional<std::string> Ble::AuthChallengeLineUtf8(std::string_view clientNonceHex)
{
    std::string nonce;
    if (!NormalizeHex(clientNonceHex, 16, nonce)) return std::nullopt;
    return "AUTH2 " + nonce + '\n';
}

std::optional<std::string> Ble::AuthProofLineUtf8(std::string_view clientNonceHex, std::string_view clientProofHex)
{
    std::string nonce, proof;
    if (!NormalizeHex(clientNonceHex, 16, nonce)) return std::nullopt;
    if (!NormalizeHex(clientProofHex, 32, proof)) return std::nullopt;
    return "AUTH2 " + nonce + " " + proof + '\n';
}

std::string Ble::ComputeAuthServerProofHex(std::string_view tokenUtf8, std::string_view clientNonceHex, std::string_view serverNonceHex)
{
    return AuthProofHex(tokenUtf8, "GPRO-AUTH-S", clientNonceHex, serverNonceHex);
}

std::string Ble::ComputeAuthClientProofHex(std::string_view tokenUtf8, std::string_view clientNonceHex, std::string_view serverNonceHex)
{
    return AuthProofHex(tokenUtf8, "GPRO-AUTH-C", clientNonceHex, serverNonceHex);
}

bool Ble::ConstantTimeEqual(std::string_view a, std::string_view b)
{
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i)
        diff = static_cast<unsigned char>(diff | (static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i])));
    return diff == 0;
}

std::optional<std::string> Ble::CommandLine(Command command, int value)
{
    switch (command)
    {
    case Command::State:     return "STATE\n";
    case Command::FullState: return "FULLSTATE\n";
    case Command::Ping:      return "PING\n";
    case Command::Mute:      return "MUTE\n";
    case Command::ResetPic:  return "RESETPIC\n";
    case Command::Source:
        if (!GPro::IsValidSource(value)) return std::nullopt;
        return "SOURCE " + std::to_string(value) + '\n';
    case Command::Volume:
        if (value < 0 || value > 100) return std::nullopt;
        return "VOLUME " + std::to_string(value) + '\n';
    case Command::Backlight:
        if (value < 1 || value > 100) return std::nullopt;
        return "BACKLIGHT " + std::to_string(value) + '\n';
    default:
        return std::nullopt;
    }
}

std::optional<std::string> Ble::SetParamLine(std::string_view key, int value)
{
    if (!IsSafeAsciiToken(key)) return std::nullopt;
    return "SET " + std::string(key) + " " + std::to_string(value) + '\n';
}

std::optional<std::string> Ble::ColorGainsLine(int r, int g, int b)
{
    if (r < 524 || r > 1524 || g < 524 || g > 1524 || b < 524 || b > 1524) return std::nullopt;
    return "COLORGAINS " + std::to_string(r) + " " + std::to_string(g) + " " + std::to_string(b) + '\n';
}

std::optional<std::string> Ble::LightLine(int mode, int illumination, int colorTemp, int colorValue)
{
    if (mode < 0 || mode > 4 || illumination < 0 || illumination > 14 ||
        colorTemp < 0 || colorTemp > 2 || colorValue < 0 || colorValue > 4)
        return std::nullopt;
    return "LIGHT " + std::to_string(mode) + " " + std::to_string(illumination) + " " +
           std::to_string(colorTemp) + " " + std::to_string(colorValue) + '\n';
}

std::optional<std::string> Ble::BackLightLine(int mode, int color)
{
    if (mode < 0 || mode > 5 || color < 0 || color > 11)
        return std::nullopt;
    return "ATMOS " + std::to_string(mode) + " " + std::to_string(color) + '\n';
}

std::optional<std::string> Ble::KeyLine(std::string_view keycode)
{
    if (!IsSafeAsciiToken(keycode)) return std::nullopt;
    return "KEY " + std::string(keycode) + '\n';
}

std::optional<std::string> Ble::PresetLine(std::string_view jsonPayload)
{
    if (jsonPayload.empty() || jsonPayload.size() > 1900) return std::nullopt;
    for (unsigned char c : jsonPayload)
        if (c < 32 || c == 127) return std::nullopt;
    return "PRESET " + std::string(jsonPayload) + '\n';
}

std::optional<Ble::Response> Ble::Decode(std::string_view json)
{
    if (json.size() < 2 || json.front() != '{') return std::nullopt;
    auto cmdStr = ParseJsonString(json, "cmd");
    auto ok = ParseJsonBool(json, "ok");
    if (!cmdStr || !ok) return std::nullopt;

    auto it = std::find(std::begin(kCommandNames), std::end(kCommandNames), *cmdStr);
    if (it == std::end(kCommandNames)) return std::nullopt;

    Response reply{};
    reply.command = static_cast<Command>(it - std::begin(kCommandNames));
    reply.ok = *ok;

    auto errStr = ParseJsonString(json, "err");
    if (reply.ok && errStr) return std::nullopt;
    if (!reply.ok && !errStr) return std::nullopt;
    if (errStr)
    {
        if (*errStr == "unsupported") reply.error = Error::Unsupported;
        else if (*errStr == "not_applied") reply.error = Error::NotApplied;
        else reply.error = Error::Failed;
    }

    reply.source = ParseJsonInt(json, "source", 23, 30);
    if (reply.source && !GPro::IsValidSource(*reply.source)) reply.source.reset();
    reply.volume = ParseJsonInt(json, "volume", 0, 100);
    reply.volumeMax = ParseJsonInt(json, "volumeMax", 1, 100);
    reply.backlight = ParseJsonInt(json, "backlight", 1, 100);
    reply.muted = ParseJsonBool(json, "muted");
    reply.screenOff = ParseJsonBool(json, "screenOff");
    reply.isHdr = ParseJsonBool(json, "isHdr");

    reply.pictureMode = ParseJsonInt(json, "pictureMode", 0, 100);
    reply.pictureScenario = ParseJsonInt(json, "pictureScenario", 0, 100);
    reply.localDimming = ParseJsonInt(json, "localDimming", 0, 3);

    reply.lightSensor = ParseJsonInt(json, "lightSensor", 0, 1);
    reply.blackLevel = ParseJsonInt(json, "blackLevel", 0, 100);
    reply.contrast = ParseJsonInt(json, "contrast", 0, 100);
    reply.saturation = ParseJsonInt(json, "saturation", 0, 100);
    reply.hue = ParseJsonInt(json, "hue", 0, 100);
    reply.sharpness = ParseJsonInt(json, "sharpness", 0, 100);
    reply.colorTemp = ParseJsonInt(json, "colorTemp", 0, 8);
    reply.redGain = ParseJsonInt(json, "redGain", 524, 1524);
    reply.greenGain = ParseJsonInt(json, "greenGain", 524, 1524);
    reply.blueGain = ParseJsonInt(json, "blueGain", 524, 1524);
    reply.hdrToneMapping = ParseJsonInt(json, "hdrToneMapping", 0, 3);
    reply.dynamicDefinition = ParseJsonInt(json, "dynamicDefinition", 0, 1);
    reply.blackStretch = ParseJsonInt(json, "blackStretch", 0, 3);
    reply.memc = ParseJsonInt(json, "memc", 0, 4);
    reply.responseTime = ParseJsonInt(json, "responseTime", 1, 3);
    reply.gamut = ParseJsonInt(json, "gamut", 0, 7);

    reply.freesync = ParseJsonInt(json, "freesync", 0, 1);
    reply.mode320 = ParseJsonInt(json, "mode320", 0, 1);

    reply.crosshair = ParseJsonInt(json, "crosshair", 0, 5);
    reply.dynamicCrosshair = ParseJsonInt(json, "dynamicCrosshair", 0, 1);
    reply.sniperScope = ParseJsonInt(json, "sniperScope", 0, 10);
    reply.sniperNight = ParseJsonInt(json, "sniperNight", 0, 1);
    reply.fpsCounter = ParseJsonInt(json, "fpsCounter", 0, 2);
    reply.fpsCounterLegacy = ParseJsonInt(json, "fpsCounterLegacy", 0, 1);
    reply.stopwatch = ParseJsonInt(json, "stopwatch", 0, 1);
    reply.gameTimer = ParseJsonInt(json, "gameTimer", 0, 3600);

    reply.lightMode = ParseJsonInt(json, "lightMode", 0, 4);
    reply.lightBrightness = ParseJsonInt(json, "lightBrightness", 0, 14);
    reply.lightTemp = ParseJsonInt(json, "lightTemp", 0, 2);
    reply.lightColor = ParseJsonInt(json, "lightColor", 0, 4);
    reply.backLightMode = ParseJsonInt(json, "backLightMode", 0, 5);
    reply.backLightColor = ParseJsonInt(json, "backLightColor", 0, 11);

    reply.soundOutput = ParseJsonInt(json, "soundOutput", 0, 16);
    reply.appliedCount = ParseJsonInt(json, "applied", 0, 100);
    reply.productModel = ParseJsonString(json, "productModel");
    reply.deviceCode = ParseJsonString(json, "deviceCode");
    reply.marketName = ParseJsonString(json, "marketName");
    reply.modelId = ParseJsonString(json, "modelId");
    reply.authNonce = ParseJsonString(json, "nonce");
    reply.authProof = ParseJsonString(json, "proof");
    return reply;
}

void Ble::ApplyResponseToState(Response const& r, GPro::MonitorState& s)
{
    if (r.source) s.source = *r.source;
    if (r.backlight) s.backlight = *r.backlight;
    if (r.volume) s.volume = *r.volume;
    if (r.volumeMax) s.volumeMax = *r.volumeMax;
    if (r.muted) s.muted = *r.muted;
    if (r.screenOff) s.screenOff = *r.screenOff;
    if (r.isHdr) s.monitorHdr = *r.isHdr;

    if (r.pictureMode) s.pictureMode = *r.pictureMode;
    if (r.pictureScenario) s.pictureScenario = *r.pictureScenario;
    if (r.localDimming) s.localDimming = *r.localDimming;
    if (r.lightSensor) s.lightSensor = *r.lightSensor;
    if (r.blackLevel) s.blackLevel = *r.blackLevel;
    if (r.contrast) s.contrast = *r.contrast;
    if (r.saturation) s.saturation = *r.saturation;
    if (r.hue) s.hue = *r.hue;
    if (r.sharpness) s.sharpness = *r.sharpness;
    if (r.colorTemp) s.colorTemp = *r.colorTemp;
    if (r.redGain) s.redGain = *r.redGain;
    if (r.greenGain) s.greenGain = *r.greenGain;
    if (r.blueGain) s.blueGain = *r.blueGain;
    if (r.hdrToneMapping) s.hdrToneMapping = *r.hdrToneMapping;
    if (r.dynamicDefinition) s.dynamicDefinition = *r.dynamicDefinition;
    if (r.blackStretch) s.blackStretch = *r.blackStretch;
    if (r.memc) s.memc = *r.memc;
    if (r.responseTime) s.responseTime = *r.responseTime;
    if (r.gamut) s.gamut = *r.gamut;

    if (r.freesync) s.freesync = *r.freesync;
    if (r.mode320) s.mode320 = *r.mode320;
    if (r.crosshair) s.crosshair = *r.crosshair;
    if (r.dynamicCrosshair) s.dynamicCrosshair = *r.dynamicCrosshair;
    if (r.sniperScope) s.sniperScope = *r.sniperScope;
    if (r.sniperNight) s.sniperNight = *r.sniperNight;
    if (r.fpsCounter) s.fpsCounter = *r.fpsCounter;
    if (r.fpsCounterLegacy) s.fpsCounterLegacy = *r.fpsCounterLegacy;
    if (r.stopwatch) s.stopwatch = *r.stopwatch;
    if (r.gameTimer) s.gameTimer = *r.gameTimer;

    if (r.lightMode) s.lightMode = *r.lightMode;
    if (r.lightBrightness) s.lightBrightness = *r.lightBrightness;
    if (r.lightTemp) s.lightTemp = *r.lightTemp;
    if (r.lightColor) s.lightColor = *r.lightColor;
    if (r.backLightMode) s.backLightMode = *r.backLightMode;
    if (r.backLightColor) s.backLightColor = *r.backLightColor;

    if (r.soundOutput) s.soundOutput = *r.soundOutput;
    if (r.command == Command::FullState && r.ok) s.fullStateLoaded = true;
}

bool Ble::LineBuffer::Append(uint8_t const* bytes, size_t size, std::vector<std::string>& lines)
{
    for (size_t i = 0; i < size; ++i)
    {
        if (bytes[i] == '\n')
        {
            lines.emplace_back(std::exchange(m_pending, {}));
        }
        else if (m_pending.size() < 8192)
        {
            m_pending.push_back(static_cast<char>(bytes[i]));
        }
        else
        {
            m_pending.clear();
            return false;
        }
    }
    return true;
}
