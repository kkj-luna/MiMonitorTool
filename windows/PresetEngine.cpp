#include "PresetEngine.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace GPro
{
    namespace
    {
        std::string EscapeJson(std::string_view s)
        {
            std::string out;
            out.reserve(s.size() + 8);
            for (unsigned char c : s)
            {
                switch (c)
                {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b";  break;
                case '\f': out += "\\f";  break;
                case '\n': out += "\\n";  break;
                case '\r': out += "\\r";  break;
                case '\t': out += "\\t";  break;
                default:
                    if (c < 0x20)
                    {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                        out += buf;
                    }
                    else
                    {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
                }
            }
            return out;
        }

        // Minimal, strict, dependency-free JSON DOM parser for preset persistence & BLE replies
        struct JsonVal
        {
            enum class Type { Null, Bool, Int, String, Array, Object };
            Type type{ Type::Null };
            bool boolVal{};
            int64_t intVal{};
            std::string strVal;
            std::vector<JsonVal> arrVal;
            std::map<std::string, JsonVal> objVal;

            JsonVal const* Get(std::string const& key) const
            {
                if (type != Type::Object) return nullptr;
                auto it = objVal.find(key);
                return it == objVal.end() ? nullptr : &it->second;
            }
        };

        class JsonParser
        {
        public:
            explicit JsonParser(std::string_view src) : m_src(src) {}

            std::optional<JsonVal> Parse()
            {
                SkipWs();
                auto val = ParseValue();
                if (!val) return std::nullopt;
                SkipWs();
                if (m_pos != m_src.size()) return std::nullopt;
                return val;
            }

        private:
            void SkipWs()
            {
                while (m_pos < m_src.size() && std::isspace(static_cast<unsigned char>(m_src[m_pos])))
                    ++m_pos;
            }

            bool Match(std::string_view lit)
            {
                if (m_src.substr(m_pos, lit.size()) == lit)
                {
                    m_pos += lit.size();
                    return true;
                }
                return false;
            }

            std::optional<JsonVal> ParseValue()
            {
                SkipWs();
                if (m_pos >= m_src.size()) return std::nullopt;
                char c = m_src[m_pos];
                if (c == '{') return ParseObject();
                if (c == '[') return ParseArray();
                if (c == '"')
                {
                    auto s = ParseString();
                    if (!s) return std::nullopt;
                    JsonVal v;
                    v.type = JsonVal::Type::String;
                    v.strVal = std::move(*s);
                    return v;
                }
                if (Match("true"))
                {
                    JsonVal v;
                    v.type = JsonVal::Type::Bool;
                    v.boolVal = true;
                    return v;
                }
                if (Match("false"))
                {
                    JsonVal v;
                    v.type = JsonVal::Type::Bool;
                    v.boolVal = false;
                    return v;
                }
                if (Match("null"))
                {
                    return JsonVal{};
                }
                if (c == '-' || std::isdigit(static_cast<unsigned char>(c)))
                {
                    return ParseNumber();
                }
                return std::nullopt;
            }

            std::optional<std::string> ParseString()
            {
                if (m_pos >= m_src.size() || m_src[m_pos] != '"') return std::nullopt;
                ++m_pos;
                std::string out;
                while (m_pos < m_src.size())
                {
                    char c = m_src[m_pos++];
                    if (c == '"') return out;
                    if (c == '\\')
                    {
                        if (m_pos >= m_src.size()) return std::nullopt;
                        char esc = m_src[m_pos++];
                        switch (esc)
                        {
                        case '"':  out.push_back('"'); break;
                        case '\\': out.push_back('\\'); break;
                        case '/':  out.push_back('/'); break;
                        case 'b':  out.push_back('\b'); break;
                        case 'f':  out.push_back('\f'); break;
                        case 'n':  out.push_back('\n'); break;
                        case 'r':  out.push_back('\r'); break;
                        case 't':  out.push_back('\t'); break;
                        case 'u':
                        {
                            if (m_pos + 4 > m_src.size()) return std::nullopt;
                            uint32_t cp = 0;
                            for (int i = 0; i < 4; ++i)
                            {
                                char h = m_src[m_pos++];
                                cp <<= 4;
                                if (h >= '0' && h <= '9') cp |= (h - '0');
                                else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                                else return std::nullopt;
                            }
                            if (cp <= 0x7F)
                            {
                                out.push_back(static_cast<char>(cp));
                            }
                            else if (cp <= 0x7FF)
                            {
                                out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
                                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            }
                            else
                            {
                                out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
                                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                            }
                            break;
                        }
                        default:
                            return std::nullopt;
                        }
                    }
                    else
                    {
                        out.push_back(c);
                    }
                }
                return std::nullopt;
            }

            std::optional<JsonVal> ParseNumber()
            {
                size_t start = m_pos;
                if (m_src[m_pos] == '-') ++m_pos;
                if (m_pos >= m_src.size() || !std::isdigit(static_cast<unsigned char>(m_src[m_pos])))
                    return std::nullopt;
                while (m_pos < m_src.size() && std::isdigit(static_cast<unsigned char>(m_src[m_pos])))
                    ++m_pos;
                bool isFloat = false;
                if (m_pos < m_src.size() && m_src[m_pos] == '.')
                {
                    isFloat = true;
                    ++m_pos;
                    while (m_pos < m_src.size() && std::isdigit(static_cast<unsigned char>(m_src[m_pos])))
                        ++m_pos;
                }
                if (m_pos < m_src.size() && (m_src[m_pos] == 'e' || m_src[m_pos] == 'E'))
                {
                    isFloat = true;
                    ++m_pos;
                    if (m_pos < m_src.size() && (m_src[m_pos] == '+' || m_src[m_pos] == '-')) ++m_pos;
                    while (m_pos < m_src.size() && std::isdigit(static_cast<unsigned char>(m_src[m_pos])))
                        ++m_pos;
                }
                std::string numStr(m_src.substr(start, m_pos - start));
                JsonVal v;
                v.type = JsonVal::Type::Int;
                try
                {
                    v.intVal = isFloat ? static_cast<int64_t>(std::stod(numStr)) : std::stoll(numStr);
                }
                catch (...)
                {
                    return std::nullopt;
                }
                return v;
            }

            std::optional<JsonVal> ParseArray()
            {
                ++m_pos; // '['
                JsonVal arr;
                arr.type = JsonVal::Type::Array;
                SkipWs();
                if (m_pos < m_src.size() && m_src[m_pos] == ']')
                {
                    ++m_pos;
                    return arr;
                }
                while (m_pos < m_src.size())
                {
                    auto item = ParseValue();
                    if (!item) return std::nullopt;
                    arr.arrVal.push_back(std::move(*item));
                    SkipWs();
                    if (m_pos < m_src.size() && m_src[m_pos] == ',')
                    {
                        ++m_pos;
                        continue;
                    }
                    if (m_pos < m_src.size() && m_src[m_pos] == ']')
                    {
                        ++m_pos;
                        return arr;
                    }
                    return std::nullopt;
                }
                return std::nullopt;
            }

            std::optional<JsonVal> ParseObject()
            {
                ++m_pos; // '{'
                JsonVal obj;
                obj.type = JsonVal::Type::Object;
                SkipWs();
                if (m_pos < m_src.size() && m_src[m_pos] == '}')
                {
                    ++m_pos;
                    return obj;
                }
                while (m_pos < m_src.size())
                {
                    SkipWs();
                    auto key = ParseString();
                    if (!key) return std::nullopt;
                    SkipWs();
                    if (m_pos >= m_src.size() || m_src[m_pos] != ':') return std::nullopt;
                    ++m_pos;
                    auto val = ParseValue();
                    if (!val) return std::nullopt;
                    obj.objVal[std::move(*key)] = std::move(*val);
                    SkipWs();
                    if (m_pos < m_src.size() && m_src[m_pos] == ',')
                    {
                        ++m_pos;
                        continue;
                    }
                    if (m_pos < m_src.size() && m_src[m_pos] == '}')
                    {
                        ++m_pos;
                        return obj;
                    }
                    return std::nullopt;
                }
                return std::nullopt;
            }

            std::string_view m_src;
            size_t m_pos{ 0 };
        };

        void WriteIntMap(std::ostringstream& os, std::map<std::string, int> const& m)
        {
            os << "{";
            bool first = true;
            for (auto const& [k, v] : m)
            {
                if (!first) os << ",";
                first = false;
                os << "\"" << EscapeJson(k) << "\":" << v;
            }
            os << "}";
        }

        void ReadIntMap(JsonVal const* node, std::map<std::string, int>& out)
        {
            if (!node || node->type != JsonVal::Type::Object) return;
            for (auto const& [k, v] : node->objVal)
            {
                if (v.type == JsonVal::Type::Int)
                    out[k] = static_cast<int>(v.intVal);
                else if (v.type == JsonVal::Type::Bool)
                    out[k] = v.boolVal ? 1 : 0;
            }
        }

        char const* SystemHdrToString(SystemHdrAction action)
        {
            switch (action)
            {
            case SystemHdrAction::ForceSdr: return "sdr";
            case SystemHdrAction::ForceHdr: return "hdr";
            default: return "unchanged";
            }
        }

        std::optional<SystemHdrAction> ParseSystemHdr(JsonVal const* node)
        {
            if (!node) return std::nullopt;
            if (node->type == JsonVal::Type::Int)
            {
                int v = static_cast<int>(node->intVal);
                if (v >= 0 && v <= 2) return static_cast<SystemHdrAction>(v);
                return std::nullopt;
            }
            if (node->type == JsonVal::Type::String)
            {
                if (node->strVal == "unchanged") return SystemHdrAction::Unchanged;
                if (node->strVal == "sdr") return SystemHdrAction::ForceSdr;
                if (node->strVal == "hdr") return SystemHdrAction::ForceHdr;
                return std::nullopt;
            }
            return std::nullopt;
        }

        void WritePreset(std::ostringstream& os, PresetGroup const& p)
        {
            os << "{"
               << "\"id\":\"" << EscapeJson(p.id) << "\","
               << "\"name\":\"" << EscapeJson(p.name) << "\","
               << "\"icon\":\"" << EscapeJson(p.iconGlyph) << "\","
               << "\"showInQuickPanel\":" << (p.showInQuickPanel ? "true" : "false") << ","
               << "\"systemHdr\":\"" << SystemHdrToString(p.systemHdr) << "\","
               << "\"options\":{"
               << "\"picture\":" << (p.options.picture ? "true" : "false") << ","
               << "\"displaySync\":" << (p.options.displaySync ? "true" : "false") << ","
               << "\"gameTools\":" << (p.options.gameTools ? "true" : "false") << ","
               << "\"screenLight\":" << (p.options.screenLight ? "true" : "false") << ","
               << "\"audio\":" << (p.options.audio ? "true" : "false") << ","
               << "\"inputSource\":" << (p.options.inputSource ? "true" : "false")
               << "},"
               << "\"hotkey\":{\"modifiers\":" << p.hotkey.modifiers << ",\"vk\":" << p.hotkey.vkCode << "},"
               << "\"sdr\":";
            WriteIntMap(os, p.sdrPicture.values);
            os << ",\"hdr\":";
            WriteIntMap(os, p.hdrPicture.values);
            os << ",\"shared\":";
            WriteIntMap(os, p.sharedValues);
            os << "}";
        }

        std::optional<PresetGroup> ReadPreset(JsonVal const& node)
        {
            if (node.type != JsonVal::Type::Object) return std::nullopt;
            auto id = node.Get("id");
            auto name = node.Get("name");
            if (!id || id->type != JsonVal::Type::String || id->strVal.empty()) return std::nullopt;
            if (!name || name->type != JsonVal::Type::String || name->strVal.empty()) return std::nullopt;

            PresetGroup p;
            p.id = id->strVal;
            p.name = name->strVal;
            if (auto icon = node.Get("icon"); icon && icon->type == JsonVal::Type::String)
                p.iconGlyph = icon->strVal;
            if (auto quick = node.Get("showInQuickPanel"); quick && quick->type == JsonVal::Type::Bool)
                p.showInQuickPanel = quick->boolVal;
            if (auto sh = ParseSystemHdr(node.Get("systemHdr")))
                p.systemHdr = *sh;

            if (auto opts = node.Get("options"); opts && opts->type == JsonVal::Type::Object)
            {
                auto getBool = [&](char const* k, bool def) {
                    auto v = opts->Get(k);
                    return (v && v->type == JsonVal::Type::Bool) ? v->boolVal : def;
                };
                p.options.picture     = getBool("picture", true);
                p.options.displaySync = getBool("displaySync", false);
                p.options.gameTools   = getBool("gameTools", false);
                p.options.screenLight = getBool("screenLight", false);
                p.options.audio       = getBool("audio", false);
                p.options.inputSource = getBool("inputSource", false);
            }

            if (auto hk = node.Get("hotkey"); hk && hk->type == JsonVal::Type::Object)
            {
                if (auto m = hk->Get("modifiers"); m && m->type == JsonVal::Type::Int)
                    p.hotkey.modifiers = static_cast<uint32_t>(m->intVal);
                if (auto vk = hk->Get("vk"); vk && vk->type == JsonVal::Type::Int)
                    p.hotkey.vkCode = static_cast<uint32_t>(vk->intVal);
            }

            auto readSlot = [&](char const* canonicalKey, char const* legacyPopKey,
                                char const* legacyPictureKey, PictureSlot& slot) {
                if (auto canonical = node.Get(canonicalKey); canonical && canonical->type == JsonVal::Type::Object)
                {
                    ReadIntMap(canonical, slot.values);
                    if (auto pop = node.Get(legacyPopKey); pop && pop->type == JsonVal::Type::Bool)
                        slot.populated = pop->boolVal;
                    else
                        slot.populated = !slot.values.empty();
                    return;
                }
                ReadIntMap(node.Get(legacyPictureKey), slot.values);
                if (auto pop = node.Get(legacyPopKey); pop && pop->type == JsonVal::Type::Bool)
                    slot.populated = pop->boolVal;
                else
                    slot.populated = !slot.values.empty();
            };
            readSlot("sdr", "sdrPopulated", "sdrPicture", p.sdrPicture);
            readSlot("hdr", "hdrPopulated", "hdrPicture", p.hdrPicture);

            ReadIntMap(node.Get("shared"), p.sharedValues);
            return p;
        }

        bool OptionEnabled(PresetOptions const& opts, std::string_view group)
        {
            if (group == "picture") return opts.picture;
            if (group == "display_sync") return opts.displaySync;
            if (group == "game_tools") return opts.gameTools;
            if (group == "screen_light") return opts.screenLight;
            if (group == "audio") return opts.audio;
            if (group == "input_source") return opts.inputSource;
            return true;
        }
    }

    std::string HotkeyBinding::FormatUtf8() const
    {
        if (Empty()) return "未绑定";
        std::string out;
        if (modifiers & kModControl) out += "Ctrl+";
        if (modifiers & kModAlt) out += "Alt+";
        if (modifiers & kModShift) out += "Shift+";
        if (modifiers & kModWin) out += "Win+";
        if (vkCode >= '0' && vkCode <= '9')
            out.push_back(static_cast<char>(vkCode));
        else if (vkCode >= 'A' && vkCode <= 'Z')
            out.push_back(static_cast<char>(vkCode));
        else if (vkCode >= 0x70 && vkCode <= 0x7B)
            out += "F" + std::to_string(vkCode - 0x70 + 1);
        else
            out += "VK" + std::to_string(vkCode);
        return out;
    }

    std::string_view KeyOptionGroup(std::string_view key)
    {
        if (key == "source") return "input_source";
        if (key == "freesync" || key == "mode_320") return "display_sync";
        if (key == "crosshair" || key == "dynamic_crosshair" || key == "sniper_scope" ||
            key == "sniper_night" || key == "fps_counter" || key == "fps_counter_legacy" ||
            key == "stopwatch" || key == "game_timer")
            return "game_tools";
        if (key == "light_mode" || key == "light_brightness" || key == "light_temp" ||
            key == "light_color" || key == "back_light_mode" || key == "back_light_color")
            return "screen_light";
        if (key == "sound_output" || key == "volume" || key == "muted")
            return "audio";
        return "picture";
    }

    bool IsPictureKey(std::string_view key)
    {
        return KeyOptionGroup(key) == "picture";
    }

    PictureSlot CapturePictureSlot(MonitorState const& state, bool isHdr)
    {
        PictureSlot slot;
        slot.populated = true;
        int mode = ResolveTargetPictureMode(state.pictureMode, isHdr);
        slot.values["picture_mode"] = mode;
        slot.values["light_sensor"] = state.lightSensor ? 1 : 0;
        slot.values["backlight"] = std::clamp(state.backlight > 0 ? state.backlight : 50, 1, 100);
        slot.values["black_level"] = std::clamp(state.blackLevel, 0, 100);
        slot.values["contrast"] = std::clamp(state.contrast, 0, 100);
        slot.values["saturation"] = std::clamp(state.saturation, 0, 100);
        slot.values["hue"] = std::clamp(state.hue, 0, 100);
        slot.values["sharpness"] = std::clamp(state.sharpness, 0, 100);
        slot.values["color_temp"] = state.colorTemp;
        if (state.colorTemp == 3)
        {
            slot.values["red_gain"] = std::clamp(state.redGain, 524, 1524);
            slot.values["green_gain"] = std::clamp(state.greenGain, 524, 1524);
            slot.values["blue_gain"] = std::clamp(state.blueGain, 524, 1524);
        }
        slot.values["local_dimming"] = std::clamp(state.localDimming, 0, 3);
        if (isHdr || IsHdrPictureMode(mode))
            slot.values["hdr_tone_mapping"] = std::clamp(state.hdrToneMapping, 0, 3);
        slot.values["dynamic_definition"] = state.dynamicDefinition ? 1 : 0;
        if (state.blackStretch >= 0)
            slot.values["black_stretch"] = std::clamp(state.blackStretch, 0, 3);
        slot.values["memc"] = std::clamp(state.memc, 0, 4);
        slot.values["response_time"] = std::clamp(state.responseTime, 1, 3);
        slot.values["gamut"] = std::clamp(state.gamut, 0, 7);
        return slot;
    }

    std::map<std::string, int> CaptureSharedValues(MonitorState const& state)
    {
        std::map<std::string, int> shared;
        if (IsValidSource(state.source))
            shared["source"] = state.source;
        shared["freesync"] = state.freesync ? 1 : 0;
        shared["mode_320"] = state.mode320 ? 1 : 0;
        shared["crosshair"] = std::clamp(state.crosshair, 0, 5);
        shared["dynamic_crosshair"] = state.dynamicCrosshair ? 1 : 0;
        shared["sniper_scope"] = state.sniperScope;
        shared["sniper_night"] = state.sniperNight ? 1 : 0;
        shared["fps_counter"] = std::clamp(state.fpsCounter, 0, 2);
        if (state.fpsCounterLegacy >= 0)
            shared["fps_counter_legacy"] = state.fpsCounterLegacy ? 1 : 0;
        shared["stopwatch"] = state.stopwatch ? 1 : 0;
        shared["game_timer"] = state.gameTimer;
        shared["light_mode"] = std::clamp(state.lightMode, 0, 4);
        shared["light_brightness"] = std::clamp(state.lightBrightness, 0, 14);
        shared["light_temp"] = std::clamp(state.lightTemp, 0, 2);
        shared["light_color"] = std::clamp(state.lightColor, 0, 4);
        if (state.backLightMode >= 0)
            shared["back_light_mode"] = std::clamp(state.backLightMode, 0, 5);
        if (state.backLightColor >= 0)
            shared["back_light_color"] = std::clamp(state.backLightColor, 0, 11);
        shared["sound_output"] = state.soundOutput;
        shared["volume"] = std::clamp(state.volume, 0, 100);
        shared["muted"] = state.muted ? 1 : 0;
        return shared;
    }

    std::map<std::string, int> ComposePresetPayload(PresetGroup const& preset, bool isHdr)
    {
        std::map<std::string, int> out;

        // 1. Include enabled shared groups
        for (auto const& [key, value] : preset.sharedValues)
        {
            auto group = KeyOptionGroup(key);
            if (group != "picture" && OptionEnabled(preset.options, group))
            {
                out[key] = value;
            }
        }

        // 2. Include SDR or HDR picture slot strictly isolated (never leaking SDR backlight into HDR!)
        if (preset.options.picture)
        {
            auto const& preferred = isHdr ? preset.hdrPicture : preset.sdrPicture;
            auto const& fallback  = isHdr ? preset.sdrPicture : preset.hdrPicture;

            if (preferred.populated && !preferred.values.empty())
            {
                for (auto const& [k, v] : preferred.values)
                {
                    if (IsPictureKey(k))
                        out[k] = (k == "picture_mode") ? ResolveTargetPictureMode(v, isHdr) : v;
                }
            }
            else if (fallback.populated && !fallback.values.empty())
            {
                // Cross-slot fallback: route ONLY picture_mode to the active SDR/HDR pool
                auto it = fallback.values.find("picture_mode");
                if (it != fallback.values.end())
                    out["picture_mode"] = ResolveTargetPictureMode(it->second, isHdr);
            }
        }

        // Ensure color_gains only apply when color_temp == 3 (custom)
        auto ctIt = out.find("color_temp");
        if (ctIt == out.end() || ctIt->second != 3)
        {
            out.erase("red_gain");
            out.erase("green_gain");
            out.erase("blue_gain");
        }

        // Ensure hdr_tone_mapping only applies in HDR mode
        auto pmIt = out.find("picture_mode");
        int effectiveMode = pmIt != out.end() ? pmIt->second : (isHdr ? 18 : 14);
        if (!IsHdrPictureMode(effectiveMode))
        {
            out.erase("hdr_tone_mapping");
        }

        return out;
    }

    std::map<std::string, int> ComposePictureSlotPayload(PresetGroup const& preset, bool isHdr)
    {
        PresetGroup picOnly = preset;
        picOnly.options.displaySync = false;
        picOnly.options.gameTools = false;
        picOnly.options.screenLight = false;
        picOnly.options.audio = false;
        picOnly.options.inputSource = false;
        return ComposePresetPayload(picOnly, isHdr);
    }

    std::string SerializePayloadJson(std::map<std::string, int> const& payload)
    {
        std::ostringstream os;
        WriteIntMap(os, payload);
        return os.str();
    }

    std::vector<std::string> CanonicalApplyOrder()
    {
        return {
            "source",
            "freesync",
            "mode_320",
            "picture_mode",
            "light_sensor",
            "backlight",
            "black_level",
            "contrast",
            "saturation",
            "hue",
            "sharpness",
            "color_temp",
            "red_gain",
            "green_gain",
            "blue_gain",
            "local_dimming",
            "hdr_tone_mapping",
            "dynamic_definition",
            "memc",
            "response_time",
            "gamut",
            "crosshair",
            "dynamic_crosshair",
            "sniper_scope",
            "sniper_night",
            "fps_counter",
            "stopwatch",
            "game_timer",
            "light_mode",
            "sound_output",
            "volume",
            "muted",
        };
    }

    PresetStore::PresetStore()
    {
        LoadDefaults();
    }

    void PresetStore::LoadDefaults()
    {
        m_presets.clear();
        m_baseline.reset();
        m_activePresetId.clear();

        // 1. 日常办公 (Office / Coding)
        {
            PresetGroup p;
            p.id = "office";
            p.name = "日常办公";
            p.iconGlyph = "E7F4";
            p.options.picture = true;
            p.options.displaySync = true;
            p.options.gameTools = true;
            p.options.screenLight = true;
            p.hotkey = { kModControl | kModAlt, '1' };
            p.sdrPicture.populated = true;
            p.sdrPicture.values = {
                { "picture_mode", 14 }, { "backlight", 45 }, { "local_dimming", 0 },
                { "color_temp", 1 }, { "gamut", 3 }, { "response_time", 2 },
                { "black_level", 50 }, { "contrast", 50 }, { "saturation", 50 }, { "sharpness", 50 }
            };
            p.hdrPicture.populated = true;
            p.hdrPicture.values = {
                { "picture_mode", 18 }, { "backlight", 65 }, { "local_dimming", 2 },
                { "color_temp", 1 }, { "hdr_tone_mapping", 0 }
            };
            p.sharedValues = {
                { "freesync", 0 }, { "mode_320", 0 },
                { "crosshair", 0 }, { "sniper_scope", 0 }, { "fps_counter", 0 },
                { "light_mode", 0 }, { "light_brightness", 8 }, { "light_temp", 1 }, { "light_color", 0 }
            };
            m_presets.push_back(std::move(p));
        }

        // 2. FPS 竞技 (Competitive Gaming)
        {
            PresetGroup p;
            p.id = "fps_game";
            p.name = "FPS 竞技";
            p.iconGlyph = "E7FC";
            p.options.picture = true;
            p.options.displaySync = true;
            p.options.gameTools = true;
            p.options.screenLight = true;
            p.hotkey = { kModControl | kModAlt, '2' };
            p.sdrPicture.populated = true;
            p.sdrPicture.values = {
                { "picture_mode", 10 }, { "backlight", 80 }, { "local_dimming", 1 },
                { "color_temp", 0 }, { "gamut", 0 }, { "response_time", 3 },
                { "black_level", 55 }, { "contrast", 55 }, { "saturation", 55 }, { "sharpness", 60 }
            };
            p.hdrPicture.populated = true;
            p.hdrPicture.values = {
                { "picture_mode", 16 }, { "backlight", 100 }, { "local_dimming", 3 },
                { "color_temp", 1 }, { "response_time", 3 }, { "hdr_tone_mapping", 1 }
            };
            p.sharedValues = {
                { "freesync", 1 }, { "mode_320", 0 },
                { "crosshair", 1 }, { "dynamic_crosshair", 1 }, { "fps_counter", 1 },
                { "light_mode", 1 }, { "light_brightness", 12 }, { "light_temp", 1 }, { "light_color", 0 }
            };
            m_presets.push_back(std::move(p));
        }

        // 3. HDR 影院 (Cinema / HDR Media)
        {
            PresetGroup p;
            p.id = "cinema";
            p.name = "HDR 影院";
            p.iconGlyph = "E714";
            p.systemHdr = SystemHdrAction::ForceHdr;
            p.options.picture = true;
            p.options.displaySync = true;
            p.options.gameTools = true;
            p.options.screenLight = true;
            p.hotkey = { kModControl | kModAlt, '3' };
            p.sdrPicture.populated = true;
            p.sdrPicture.values = {
                { "picture_mode", 9 }, { "backlight", 65 }, { "local_dimming", 3 },
                { "color_temp", 2 }, { "gamut", 6 }, { "response_time", 2 }, { "memc", 1 }
            };
            p.hdrPicture.populated = true;
            p.hdrPicture.values = {
                { "picture_mode", 17 }, { "backlight", 100 }, { "local_dimming", 3 },
                { "color_temp", 2 }, { "gamut", 0 }, { "hdr_tone_mapping", 0 }
            };
            p.sharedValues = {
                { "freesync", 0 }, { "mode_320", 0 },
                { "crosshair", 0 }, { "fps_counter", 0 },
                { "light_mode", 1 }, { "light_brightness", 10 }, { "light_temp", 2 }, { "light_color", 0 }
            };
            m_presets.push_back(std::move(p));
        }

        // 4. 夜间护眼 (Night Reading)
        {
            PresetGroup p;
            p.id = "night";
            p.name = "夜间护眼";
            p.iconGlyph = "E708";
            p.options.picture = true;
            p.options.screenLight = true;
            p.hotkey = { kModControl | kModAlt, '4' };
            p.sdrPicture.populated = true;
            p.sdrPicture.values = {
                { "picture_mode", 14 }, { "backlight", 18 }, { "local_dimming", 1 },
                { "color_temp", 2 }, { "gamut", 3 }, { "black_level", 48 }, { "contrast", 48 }
            };
            p.hdrPicture.populated = true;
            p.hdrPicture.values = {
                { "picture_mode", 18 }, { "backlight", 30 }, { "local_dimming", 2 },
                { "color_temp", 2 }, { "hdr_tone_mapping", 0 }
            };
            p.sharedValues = {
                { "light_mode", 0 }, { "light_brightness", 4 }, { "light_temp", 2 }, { "light_color", 0 }
            };
            m_presets.push_back(std::move(p));
        }
    }

    std::string PresetStore::SaveToJson() const
    {
        std::ostringstream os;
        os << "{\"version\":2,"
           << "\"activePresetId\":\"" << EscapeJson(m_activePresetId) << "\",";
        if (m_baseline)
        {
            os << "\"baseline\":";
            WritePreset(os, *m_baseline);
            os << ",";
        }
        os << "\"presets\":[";
        for (size_t i = 0; i < m_presets.size(); ++i)
        {
            if (i > 0) os << ",";
            WritePreset(os, m_presets[i]);
        }
        os << "]}";
        return os.str();
    }

    bool PresetStore::LoadFromJson(std::string const& jsonText)
    {
        JsonParser parser(jsonText);
        auto root = parser.Parse();
        if (!root || root->type != JsonVal::Type::Object) return false;

        auto list = root->Get("presets");
        if (!list || list->type != JsonVal::Type::Array) return false;

        std::vector<PresetGroup> parsed;
        std::unordered_set<std::string> seenIds;
        for (auto const& item : list->arrVal)
        {
            auto p = ReadPreset(item);
            if (p && seenIds.insert(p->id).second)
                parsed.push_back(std::move(*p));
        }

        m_presets = std::move(parsed);
        m_baseline.reset();
        if (auto base = root->Get("baseline"))
            m_baseline = ReadPreset(*base);

        m_activePresetId.clear();
        if (auto act = root->Get("activePresetId"); act && act->type == JsonVal::Type::String)
        {
            if (FindById(act->strVal))
                m_activePresetId = act->strVal;
        }
        return true;
    }

    bool PresetStore::LoadFromFile(std::string const& path)
    {
        auto fsPath = std::filesystem::u8path(path);
        std::ifstream file(fsPath, std::ios::binary);
        if (!file) return false;
        std::ostringstream ss;
        ss << file.rdbuf();
        return LoadFromJson(ss.str());
    }

    bool PresetStore::SaveToFile(std::string const& path) const
    {
        auto dstPath = std::filesystem::u8path(path);
        auto tmpPath = std::filesystem::u8path(path + ".tmp");
        {
            std::ofstream file(tmpPath, std::ios::binary | std::ios::trunc);
            if (!file) return false;
            auto text = SaveToJson();
            file.write(text.data(), static_cast<std::streamsize>(text.size()));
            file.flush();
            if (!file.good()) return false;
        }
#ifdef _WIN32
        return MoveFileExW(tmpPath.c_str(), dstPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
        std::error_code ec;
        std::filesystem::rename(tmpPath, dstPath, ec);
        return !ec;
#endif
    }

    PresetGroup const* PresetStore::FindById(std::string_view id) const
    {
        for (auto const& p : m_presets)
            if (p.id == id) return &p;
        return nullptr;
    }

    PresetGroup* PresetStore::FindById(std::string_view id)
    {
        for (auto& p : m_presets)
            if (p.id == id) return &p;
        return nullptr;
    }

    PresetGroup const* PresetStore::FindByHotkey(HotkeyBinding const& hotkey) const
    {
        if (hotkey.Empty()) return nullptr;
        for (auto const& p : m_presets)
            if (p.hotkey == hotkey) return &p;
        return nullptr;
    }

    std::string PresetStore::GenerateUniqueId(std::string const& prefix) const
    {
        for (int i = 1; i < 10000; ++i)
        {
            std::string candidate = prefix + "_" + std::to_string(i);
            if (!FindById(candidate)) return candidate;
        }
        return prefix + "_custom";
    }

    std::string PresetStore::MakeUniqueName(std::string const& baseName, std::string_view excludeId) const
    {
        auto exists = [&](std::string const& candidate) {
            for (auto const& p : m_presets)
                if (p.id != excludeId && p.name == candidate) return true;
            return false;
        };
        if (!exists(baseName)) return baseName;
        for (int i = 2; i < 1000; ++i)
        {
            std::string candidate = baseName + " (" + std::to_string(i) + ")";
            if (!exists(candidate)) return candidate;
        }
        return baseName + " (新)";
    }

    std::string PresetStore::CreateFromSnapshot(
        std::string const& name,
        MonitorState const& state,
        bool isHdr,
        PresetOptions const& options)
    {
        PresetGroup p;
        p.id = GenerateUniqueId("preset");
        p.name = MakeUniqueName(name.empty() ? "自定义预设" : name);
        p.options = options;
        if (isHdr)
            p.hdrPicture = CapturePictureSlot(state, true);
        else
            p.sdrPicture = CapturePictureSlot(state, false);
        p.sharedValues = CaptureSharedValues(state);
        p.showInQuickPanel = true;
        std::string id = p.id;
        m_presets.push_back(std::move(p));
        return id;
    }

    bool PresetStore::UpdateSlotFromSnapshot(std::string_view id, MonitorState const& state, bool isHdr)
    {
        auto* preset = FindById(id);
        if (!preset) return false;
        if (isHdr)
            preset->hdrPicture = CapturePictureSlot(state, true);
        else
            preset->sdrPicture = CapturePictureSlot(state, false);
        preset->sharedValues = CaptureSharedValues(state);
        return true;
    }

    bool PresetStore::AddOrUpdate(PresetGroup preset)
    {
        if (preset.name.empty()) return false;
        if (preset.id.empty()) preset.id = GenerateUniqueId("preset");
        if (auto* existing = FindById(preset.id))
        {
            *existing = std::move(preset);
            return true;
        }
        m_presets.push_back(std::move(preset));
        return true;
    }

    std::optional<std::string> PresetStore::Clone(std::string_view id)
    {
        auto const* orig = FindById(id);
        if (!orig) return std::nullopt;
        PresetGroup copy = *orig;
        copy.id = GenerateUniqueId("preset");
        copy.name = MakeUniqueName(orig->name + " 副本");
        copy.hotkey = {};
        std::string newId = copy.id;
        m_presets.push_back(std::move(copy));
        return newId;
    }

    bool PresetStore::Remove(std::string_view id)
    {
        auto it = std::find_if(m_presets.begin(), m_presets.end(),
            [&](PresetGroup const& p) { return p.id == id; });
        if (it == m_presets.end()) return false;
        m_presets.erase(it);
        if (m_activePresetId == id) m_activePresetId.clear();
        return true;
    }

    bool PresetStore::MoveUp(std::string_view id)
    {
        for (size_t i = 1; i < m_presets.size(); ++i)
        {
            if (m_presets[i].id == id)
            {
                std::swap(m_presets[i - 1], m_presets[i]);
                return true;
            }
        }
        return false;
    }

    bool PresetStore::MoveDown(std::string_view id)
    {
        for (size_t i = 0; i + 1 < m_presets.size(); ++i)
        {
            if (m_presets[i].id == id)
            {
                std::swap(m_presets[i], m_presets[i + 1]);
                return true;
            }
        }
        return false;
    }

    void PresetStore::CaptureBaselineIfUnset(MonitorState const& state, bool isHdr)
    {
        if (m_baseline) return;
        PresetGroup base;
        base.id = kBaselinePresetId;
        base.name = "无预设 (切换前快照)";
        base.options = { true, true, true, true, true, false };
        if (isHdr)
            base.hdrPicture = CapturePictureSlot(state, true);
        else
            base.sdrPicture = CapturePictureSlot(state, false);
        base.sharedValues = CaptureSharedValues(state);
        m_baseline = std::move(base);
    }

    void PresetStore::SetActivePresetId(std::string id)
    {
        if (id.empty() || id == kBaselinePresetId)
        {
            m_activePresetId.clear();
            return;
        }
        if (FindById(id))
            m_activePresetId = std::move(id);
    }

    std::string PresetStore::NextPresetId() const
    {
        if (m_presets.empty()) return {};
        if (m_activePresetId.empty()) return m_presets.front().id;
        for (size_t i = 0; i < m_presets.size(); ++i)
        {
            if (m_presets[i].id == m_activePresetId)
                return m_presets[(i + 1) % m_presets.size()].id;
        }
        return m_presets.front().id;
    }
}
