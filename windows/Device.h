#pragma once

#include "MonitorTypes.h"

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace Mtk
{
    bool DeployAllJars();
    bool JniSet(std::wstring const& key, int value, int updateFlag = 3);
    std::map<std::string, int> BatchGetJni(std::vector<std::wstring> const& keys);
    bool SetBacklight(int value);
    bool SetColorGains(int r, int g, int b);
    bool SetHdrToneMapping(int mtkValue);
    bool SetSoundOutput(int deviceId);
    bool SetScreenLight(int mode, int illumination, int colorTemp, int colorValue);
    bool SetBackLight(int mode, int color);
    void RefreshPQ();
    void RefreshGameUi();
}

namespace VolDirect
{
    bool Set(int value);
}

namespace Device
{
    std::optional<std::pair<int, int>> QueryVolume();
    bool SwitchSource(int sourceId);
    bool SetParamAdb(std::string const& key, int value, GPro::MonitorState const& currentState);
    bool SendKeyAdb(std::string const& keycode);
    bool ResetPictureModeAdb();
    bool QueryQuickStateAdb(GPro::MonitorState& outState);
    bool QueryFullStateAdb(GPro::MonitorState& outState);

    struct PresetApplySummary
    {
        int applied{ 0 };
        int failed{ 0 };
    };

    PresetApplySummary ApplyPresetAdb(std::map<std::string, int> const& payload, GPro::MonitorState const& currentState);
    std::wstring GenerateRandomToken(size_t length = 10);
    std::optional<std::string> GenerateRandomHex(size_t byteCount);
    bool InstallCompanionApp(
        std::wstring const& adbAddress,
        std::wstring const& token,
        std::function<void(std::wstring const&)> const& onProgress,
        std::wstring& outError);
}
