#include "pch.h"
#include "BleClient.h"
#include "Config.h"
#include "Device.h"
#include "Log.h"
#include <deque>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Devices.Radios.h>
#include <winrt/Windows.Storage.Streams.h>

namespace
{
    using namespace winrt;
    using namespace winrt::Windows::Devices::Bluetooth;
    using namespace winrt::Windows::Devices::Bluetooth::Advertisement;
    using namespace winrt::Windows::Devices::Bluetooth::GenericAttributeProfile;
    using namespace winrt::Windows::Devices::Radios;
    using namespace winrt::Windows::Foundation;
    using namespace winrt::Windows::Storage::Streams;
    constexpr guid serviceId("7E3A0001-9B4C-4F12-A8D5-6C1E2B3A4D00");
    constexpr guid commandId("7E3A0002-9B4C-4F12-A8D5-6C1E2B3A4D00");
    constexpr guid responseId("7E3A0003-9B4C-4F12-A8D5-6C1E2B3A4D00");
    using namespace std::chrono_literals;
}

struct Ble::Client::Impl
{
    Impl(Client& owner, Dispatch dispatch) : owner(owner), dispatch(std::move(dispatch)) {}
    Client& owner;
    Dispatch dispatch;
    Status status{ Status::Waiting };
    wchar_t const* step = L"";
    std::string token;
    std::optional<Peer> preferred;
    Peer peer;
    bool triedPreferred{}, connectingToPreferred{}, apartment{}, useUncachedDiscovery{}, adapterKnown{};
    std::chrono::seconds retryDelay{ 1 };
    uint64_t run{}, link{};
    Clock::time_point deadline = Clock::time_point::max();
    std::function<void()> timeout;
    IAsyncInfo operation{ nullptr };
    Radio radio{ nullptr };
    Radio::StateChanged_revoker radioChanged;
    BluetoothLEAdvertisementWatcher watcher{ nullptr };
    BluetoothLEAdvertisementWatcher::Received_revoker received;
    BluetoothLEAdvertisementWatcher::Stopped_revoker stopped;
    BluetoothLEDevice device{ nullptr };
    BluetoothLEDevice::ConnectionStatusChanged_revoker disconnected;
    GattDeviceService service{ nullptr };
    GattSession session{ nullptr };
    GattSession::SessionStatusChanged_revoker sessionStatus;
    GattCharacteristic writer{ nullptr }, notifier{ nullptr };
    GattCharacteristic::ValueChanged_revoker notified;
    LineBuffer buffer;

    struct Request
    {
        Command command;
        std::string line;
        Completion completion;
        size_t sent{};
        std::optional<Response> reply;
    };
    std::deque<Request> pending;
    std::optional<Request> current;

    template<typename F> auto Callback(F action, bool perLink = true)
    {
        return [weak = owner.weak_from_this(), post = dispatch, run = run, link = link, perLink,
                action = std::move(action)](auto... values) {
            post([weak, run, link, perLink, action, values...] {
                if (auto client = weak.lock())
                {
                    auto& self = *client->m_impl;
                    if (run != self.run || (perLink && link != self.link)) return;
                    try { action(self, values...); }
                    catch (hresult_access_denied const&) { self.Suspend(Status::PermissionDenied); }
                    catch (hresult_error const& error) {
                        Log::Line(std::wstring(L"BLE Windows API: ") + self.step + L" (" + std::to_wstring(error.code().value) + L")");
                        self.Recover();
                    }
                }
            });
        };
    }

    template<typename T, typename F> void Observe(IAsyncOperation<T> const& next, F action)
    {
        operation = next;
        next.Completed(Callback([action](Impl& self, IAsyncOperation<T> const& completed, AsyncStatus) {
            self.operation = nullptr;
            action(self, completed.GetResults());
        }));
    }

    void SetStatus(Status value)
    {
        if (std::exchange(status, value) != value && owner.OnStatus) owner.OnStatus(value);
    }

    void After(std::chrono::milliseconds delay, std::function<void()> action)
    {
        deadline = action ? Clock::now() + delay : Clock::time_point::max();
        timeout = std::move(action);
        if (owner.OnDeadlineChanged) owner.OnDeadlineChanged();
    }

    void StopScan()
    {
        received.revoke();
        stopped.revoke();
        if (auto old = std::exchange(watcher, nullptr))
            try { old.Stop(); } catch (hresult_error const&) {}
    }

    void CloseLink()
    {
        ++link;
        After(0ms, {});
        StopScan();
        if (auto old = std::exchange(operation, nullptr))
            try { old.Cancel(); } catch (hresult_error const&) {}
        notified.revoke();
        disconnected.revoke();
        sessionStatus.revoke();
        writer = notifier = nullptr;
        if (auto old = std::exchange(session, nullptr))
            try { old.Close(); } catch (hresult_error const&) {}
        if (auto old = std::exchange(service, nullptr))
            try { old.Close(); } catch (hresult_error const&) {}
        if (auto old = std::exchange(device, nullptr))
            try { old.Close(); } catch (hresult_error const&) {}
        buffer.Reset();
        connectingToPreferred = false;
        auto abandoned = std::exchange(current, std::nullopt);
        auto queued = std::move(pending);
        pending.clear();
        if (abandoned && abandoned->completion) abandoned->completion(std::nullopt);
        for (auto& request : queued) if (request.completion) request.completion(std::nullopt);
    }

    void Suspend(Status value)
    {
        SetStatus(value);
        CloseLink();
    }

    void Stop()
    {
        ++run;
        token.clear();
        radioChanged.revoke();
        radio = nullptr;
        adapterKnown = false;
        Suspend(Status::Waiting);
    }

    void Start(std::wstring_view tokenValue, std::optional<Peer> remembered)
    {
        Stop();
        auto tokenText = Config::WideToUtf8(tokenValue);
        if (!IsValidTokenUtf8(tokenText)) { SetStatus(Status::InvalidToken); return; }
        token = std::move(tokenText);
        preferred = remembered;
        triedPreferred = false;
        retryDelay = 1s;
        try
        {
            static thread_local bool s_apartmentInitialized = false;
            if (!s_apartmentInitialized)
            {
                winrt::init_apartment();
                s_apartmentInitialized = true;
            }
            apartment = true;
            FindAdapter();
        }
        catch (hresult_access_denied const&) { Suspend(Status::PermissionDenied); }
        catch (hresult_error const&) { Suspend(Status::Unavailable); }
    }

    void FindAdapter()
    {
        step = L"find Bluetooth adapter";
        SetStatus(Status::Waiting);
        After(8s, [this] { Recover(); });
        Observe(BluetoothAdapter::GetDefaultAsync(), [](Impl& self, BluetoothAdapter const& adapter) {
            if (!adapter || !adapter.IsLowEnergySupported())
            {
                self.Suspend(Status::Unavailable);
                self.After(30s, [ptr = &self] { ptr->FindAdapter(); });
                return;
            }
            self.Observe(adapter.GetRadioAsync(), [](Impl& self, Radio const& radio) {
                self.After(0ms, {});
                self.adapterKnown = true;
                self.radio = radio;
                if (radio)
                {
                    self.radioChanged = radio.StateChanged(auto_revoke,
                        self.Callback([](Impl& self, auto const&, auto const&) { self.RadioChanged(); }, false));
                    self.RadioChanged();
                }
                else self.Discover();
            });
        });
    }

    void RadioChanged()
    {
        auto state = radio.State();
        if (state == RadioState::Off) Suspend(Status::PoweredOff);
        else if (state == RadioState::Disabled) Suspend(Status::Unavailable);
        else if (state != RadioState::On) Suspend(Status::Waiting);
        else if (status == Status::Waiting || status == Status::Unavailable || status == Status::PoweredOff)
        {
            triedPreferred = false;
            retryDelay = 1s;
            Discover();
        }
    }

    void Discover()
    {
        if (token.empty()) return;
        if (radio && radio.State() != RadioState::On) { RadioChanged(); return; }
        if (!triedPreferred && preferred)
        {
            triedPreferred = true;
            Connect(*preferred, true);
            return;
        }
        SetStatus(Status::Scanning);
        watcher = BluetoothLEAdvertisementWatcher();
        watcher.ScanningMode(BluetoothLEScanningMode::Active);
        watcher.AdvertisementFilter().Advertisement().ServiceUuids().Append(serviceId);
        received = watcher.Received(auto_revoke, Callback([](Impl& self, auto const&, auto const& args) {
            if (self.status != Status::Scanning) return;
            auto extra = args.template try_as<IBluetoothLEAdvertisementReceivedEventArgs2>();
            if (extra ? !extra.IsConnectable() : args.AdvertisementType() != BluetoothLEAdvertisementType::ConnectableUndirected)
                return;
            int type = extra ? static_cast<int>(extra.BluetoothAddressType()) : 2;
            self.Connect({ args.BluetoothAddress(), type }, false);
        }));
        stopped = watcher.Stopped(auto_revoke, Callback([](Impl& self, auto const&, auto const& args) {
            if (self.status != Status::Scanning) return;
            if (args.Error() == BluetoothError::DisabledByUser && self.radio) self.Suspend(Status::PoweredOff);
            else if (args.Error() == BluetoothError::DisabledByPolicy || args.Error() == BluetoothError::ConsentRequired)
                self.Suspend(Status::PermissionDenied);
            else self.Recover();
        }));
        After(10s, [this] { Recover(); });
        watcher.Start();
    }

    void Connect(Peer target, bool remembered)
    {
        StopScan();
        peer = target;
        connectingToPreferred = remembered;
        SetStatus(Status::Connecting);
        step = L"resolve device";
        After(15s, [this] {
            Log::Line(std::wstring(L"BLE connection timed out: ") + step);
            Recover();
        });
        auto connection = target.addressType == 2 ? BluetoothLEDevice::FromBluetoothAddressAsync(target.address) :
            BluetoothLEDevice::FromBluetoothAddressAsync(target.address, static_cast<BluetoothAddressType>(target.addressType));
        Observe(connection, [](Impl& self, BluetoothLEDevice const& device) {
            if (!device) { self.Recover(); return; }
            self.device = device;
            self.disconnected = device.ConnectionStatusChanged(auto_revoke,
                self.Callback([](Impl& self, BluetoothLEDevice const& sender, auto const&) {
                    if ((self.status == Status::Ready || self.status == Status::Authenticating) &&
                        sender.ConnectionStatus() == BluetoothConnectionStatus::Disconnected)
                    {
                        Log::Line(L"BLE device disconnected");
                        self.Recover();
                    }
                }));
            self.DiscoverServices(self.useUncachedDiscovery ? BluetoothCacheMode::Uncached : BluetoothCacheMode::Cached);
        });
    }

    void DiscoverServices(BluetoothCacheMode cache)
    {
        step = L"discover service";
        Observe(device.GetGattServicesForUuidAsync(serviceId, cache), [cache](Impl& self, GattDeviceServicesResult const& result) {
            if (!self.Check(result.Status())) return;
            if (!result.Services().Size())
            {
                if (cache == BluetoothCacheMode::Cached) self.DiscoverServices(BluetoothCacheMode::Uncached);
                else self.Recover();
                return;
            }
            self.service = result.Services().GetAt(0);
            self.DiscoverCharacteristics(cache);
        });
    }

    void DiscoverCharacteristics(BluetoothCacheMode cache)
    {
        step = L"discover characteristics";
        Observe(service.GetCharacteristicsAsync(cache), [cache](Impl& self, GattCharacteristicsResult const& result) {
            if (self.Check(result.Status())) self.Subscribe(result, cache);
        });
    }

    bool Check(GattCommunicationStatus result)
    {
        if (result == GattCommunicationStatus::Success) return true;
        Log::Line(std::wstring(L"BLE GATT error: ") + step + L" (" + std::to_wstring(static_cast<int>(result)) + L")");
        if (result == GattCommunicationStatus::AccessDenied)
        {
            if (connectingToPreferred) Recover();
            else Suspend(Status::PermissionDenied);
        }
        else Recover();
        return false;
    }

    void Subscribe(GattCharacteristicsResult const& result, BluetoothCacheMode cache)
    {
        for (auto const& characteristic : result.Characteristics())
        {
            auto props = characteristic.CharacteristicProperties();
            if (characteristic.Uuid() == commandId && (props & GattCharacteristicProperties::Write) != GattCharacteristicProperties::None)
                writer = characteristic;
            if (characteristic.Uuid() == responseId && (props & GattCharacteristicProperties::Notify) != GattCharacteristicProperties::None)
                notifier = characteristic;
        }
        if (!writer || !notifier)
        {
            if (cache == BluetoothCacheMode::Cached) DiscoverCharacteristics(BluetoothCacheMode::Uncached);
            else Recover();
            return;
        }
        session = service.Session();
        if (session)
        {
            if (session.CanMaintainConnection()) session.MaintainConnection(true);
            sessionStatus = session.SessionStatusChanged(auto_revoke, Callback([](Impl& self, auto const&, auto const& args) {
                if (self.status == Status::Ready && args.Status() == GattSessionStatus::Closed)
                {
                    Log::Line(L"BLE GATT session closed");
                    self.Recover();
                }
            }));
        }
        notified = notifier.ValueChanged(auto_revoke, Callback([](Impl& self, auto const&, auto const& args) {
            self.Receive(args.CharacteristicValue());
        }));
        step = L"subscribe to notifications";
        Observe(notifier.WriteClientCharacteristicConfigurationDescriptorAsync(GattClientCharacteristicConfigurationDescriptorValue::Notify),
            [](Impl& self, GattCommunicationStatus result) {
                if (!self.Check(result)) return;
                self.SetStatus(Status::Authenticating);
                auto clientNonce = Device::GenerateRandomHex(16);
                auto challengeLine = clientNonce ? AuthChallengeLineUtf8(*clientNonce) : std::nullopt;
                if (!challengeLine || !clientNonce)
                {
                    self.Recover();
                    return;
                }
                self.pending.push_back({ Command::Auth, *challengeLine,
                    [ptr = &self, nonce = *clientNonce](std::optional<Response> reply) {
                        auto& self = *ptr;
                        if (!reply) return;
                        if (!reply->ok || reply->command != Command::Auth ||
                            !reply->authNonce || !reply->authProof)
                        {
                            self.Suspend(Status::AuthFailed);
                            return;
                        }
                        auto expected = ComputeAuthServerProofHex(self.token, nonce, *reply->authNonce);
                        if (expected.empty() || !ConstantTimeEqual(*reply->authProof, expected))
                        {
                            self.Suspend(Status::AuthFailed);
                            return;
                        }
                        auto clientProof = ComputeAuthClientProofHex(self.token, nonce, *reply->authNonce);
                        auto proofLine = AuthProofLineUtf8(nonce, clientProof);
                        if (!proofLine)
                        {
                            self.Suspend(Status::AuthFailed);
                            return;
                        }
                        self.pending.push_back({ Command::Auth, *proofLine,
                            [ptr = &self](std::optional<Response> second) {
                                auto& self = *ptr;
                                if (!second) return;
                                if (!second->ok || second->command != Command::Auth)
                                {
                                    self.Suspend(Status::AuthFailed);
                                    return;
                                }
                                self.retryDelay = 1s;
                                self.connectingToPreferred = false;
                                self.useUncachedDiscovery = false;
                                self.preferred = self.peer;
                                if (self.owner.OnRemember) self.owner.OnRemember(self.peer);
                                self.SetStatus(Status::Ready);
                            } });
                        self.SendNext();
                    } });
                self.SendNext();
            });
    }

    void SendNext()
    {
        if (current || pending.empty()) return;
        current = std::move(pending.front());
        pending.pop_front();
        // Preset & fullstate batch operations run multiple JNI calls on the monitor; allow up to 12s.
        auto wait = (current->command == Command::Preset || current->command == Command::FullState) ? 12s : 6s;
        After(wait, [this] { Recover(); });
        Write();
    }

    void Write()
    {
        if (current->sent == current->line.size()) { Complete(); return; }
        int maxPdu = session ? static_cast<int>(session.MaxPduSize()) : 23;
        auto size = std::min(current->line.size() - current->sent,
            static_cast<size_t>(std::max<int>(23, maxPdu) - 3));
        DataWriter data;
        auto bytes = reinterpret_cast<uint8_t const*>(current->line.data() + current->sent);
        data.WriteBytes({ bytes, bytes + size });
        current->sent += size;
        step = L"write command";
        Observe(writer.WriteValueAsync(data.DetachBuffer(), GattWriteOption::WriteWithResponse),
            [](Impl& self, GattCommunicationStatus result) { if (self.Check(result)) self.Write(); });
    }

    void Receive(IBuffer const& value)
    {
        std::vector<std::string> lines;
        if (!buffer.Append(value.data(), value.Length(), lines)) { Recover(); return; }
        auto receivingLink = link;
        for (auto const& line : lines)
        {
            auto reply = Decode(line);
            if (!reply) { Recover(); return; }
            if (current && reply->command == current->command && !current->reply)
            {
                current->reply = reply;
                Complete();
            }
            else if (status == Status::Ready &&
                     (reply->command == Command::State || reply->command == Command::FullState) &&
                     reply->ok && owner.OnState)
            {
                owner.OnState(*reply);
            }
            if (link != receivingLink) return;
        }
    }

    void Complete()
    {
        if (operation || !current->reply || current->sent != current->line.size()) return;
        After(0ms, {});
        auto finished = std::exchange(current, std::nullopt);
        if (finished->completion) finished->completion(finished->reply);
        SendNext();
    }

    void Recover()
    {
        if (token.empty()) return;
        if (status == Status::Connecting || status == Status::Authenticating) useUncachedDiscovery = true;
        bool scanNow = connectingToPreferred;
        if (status == Status::Ready) triedPreferred = false;
        Suspend(Status::Retrying);
        auto delay = scanNow ? 1ms : std::chrono::duration_cast<std::chrono::milliseconds>(retryDelay);
        if (!scanNow) retryDelay = std::min(retryDelay * 2, 30s);
        After(delay, [this] {
            if (!adapterKnown) FindAdapter();
            else Discover();
        });
    }
};

Ble::Client::Client(Dispatch dispatch) : m_impl(std::make_unique<Impl>(*this, std::move(dispatch))) {}
Ble::Client::~Client()
{
    if (m_impl)
    {
        m_impl->Stop();
    }
}
void Ble::Client::Start(std::wstring_view token, std::optional<Peer> preferred) { m_impl->Start(token, preferred); }
void Ble::Client::Stop() { m_impl->Stop(); }
void Ble::Client::Send(Command command, int value, Completion completion)
{
    auto line = CommandLine(command, value);
    if (!line) { if (completion) completion(std::nullopt); return; }
    SendRaw(command, std::move(*line), std::move(completion));
}
void Ble::Client::SendRaw(Command command, std::string line, Completion completion)
{
    if (m_impl->status != Status::Ready || line.empty() || m_impl->pending.size() >= 32)
    {
        if (completion) completion(std::nullopt);
        return;
    }
    m_impl->pending.push_back({ command, std::move(line), std::move(completion) });
    try { m_impl->SendNext(); }
    catch (winrt::hresult_error const&) { m_impl->Recover(); }
}
void Ble::Client::Tick()
{
    if (Clock::now() < m_impl->deadline) return;
    auto timeout = std::move(m_impl->timeout);
    m_impl->After(0ms, {});
    try { if (timeout) timeout(); }
    catch (winrt::hresult_access_denied const&) { m_impl->Suspend(Status::PermissionDenied); }
    catch (winrt::hresult_error const&) { m_impl->Recover(); }
}
Ble::Client::Clock::time_point Ble::Client::Deadline() const { return m_impl->deadline; }
