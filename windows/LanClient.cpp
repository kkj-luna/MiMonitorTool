#include "pch.h"

#include "LanClient.h"
#include "Config.h"
#include "Device.h"
#include "Log.h"

#include <condition_variable>
#include <deque>
#include <set>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

namespace
{
    bool EnsureWinsock()
    {
        static bool ok = [] {
            WSADATA wsa{};
            return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
        }();
        return ok;
    }

    bool ParseHostPort(std::wstring_view raw, std::string& outHost, uint16_t& outPort)
    {
        std::string utf8 = Config::WideToUtf8(raw);
        while (!utf8.empty() && (utf8.front() == ' ' || utf8.front() == '\t')) utf8.erase(utf8.begin());
        while (!utf8.empty() && (utf8.back() == ' ' || utf8.back() == '\t')) utf8.pop_back();
        if (utf8.empty()) return false;

        outPort = Lan::kDefaultPort;
        auto colon = utf8.rfind(':');
        if (colon != std::string::npos)
        {
            std::string portStr = utf8.substr(colon + 1);
            utf8 = utf8.substr(0, colon);
            try
            {
                int p = std::stoi(portStr);
                if (p < 1 || p > 65535) return false;
                outPort = static_cast<uint16_t>(p);
            }
            catch (...)
            {
                return false;
            }
        }
        if (utf8.empty()) return false;
        outHost = utf8;
        return true;
    }

    SOCKET ConnectTcpTimeout(std::string const& host, uint16_t port, int timeoutMs, std::atomic<bool> const& cancel)
    {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        addrinfo* res = nullptr;
        std::string portStr = std::to_string(port);
        if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res)
            return INVALID_SOCKET;

        SOCKET sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (sock == INVALID_SOCKET)
        {
            freeaddrinfo(res);
            return INVALID_SOCKET;
        }

        u_long nb = 1;
        ioctlsocket(sock, FIONBIO, &nb);
        connect(sock, res->ai_addr, static_cast<int>(res->ai_addrlen));
        freeaddrinfo(res);

        bool connected = false;
        int remaining = std::max(1, timeoutMs);
        while (remaining > 0 && !cancel.load())
        {
            int slice = std::min(remaining, 150);
            fd_set writeSet;
            fd_set exceptSet;
            FD_ZERO(&writeSet);
            FD_ZERO(&exceptSet);
            FD_SET(sock, &writeSet);
            FD_SET(sock, &exceptSet);
            timeval tv{};
            tv.tv_sec = slice / 1000;
            tv.tv_usec = (slice % 1000) * 1000;

            int sel = select(0, nullptr, &writeSet, &exceptSet, &tv);
            if (sel > 0)
            {
                int err = 0;
                int len = sizeof(err);
                if (FD_ISSET(sock, &writeSet) &&
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0)
                {
                    connected = true;
                }
                break;
            }
            if (sel < 0) break;
            remaining -= slice;
        }
        if (!connected || cancel.load())
        {
            closesocket(sock);
            return INVALID_SOCKET;
        }

        nb = 0;
        ioctlsocket(sock, FIONBIO, &nb);
        int nodelay = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char const*>(&nodelay), sizeof(nodelay));
        DWORD rcvTimeout = 10000;
        DWORD sndTimeout = 5000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char const*>(&rcvTimeout), sizeof(rcvTimeout));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char const*>(&sndTimeout), sizeof(sndTimeout));
        return sock;
    }

    bool SendAll(SOCKET sock, std::string_view data)
    {
        size_t sent = 0;
        while (sent < data.size())
        {
            int n = send(sock, data.data() + sent, static_cast<int>(data.size() - sent), 0);
            if (n <= 0) return false;
            sent += static_cast<size_t>(n);
        }
        return true;
    }

    std::optional<std::string> ReadLine(SOCKET sock, std::string& rxBuf)
    {
        for (;;)
        {
            auto nl = rxBuf.find('\n');
            if (nl != std::string::npos)
            {
                std::string line = rxBuf.substr(0, nl);
                rxBuf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                return line;
            }
            if (rxBuf.size() >= 16384) return std::nullopt;
            char chunk[4096];
            int n = recv(sock, chunk, sizeof(chunk), 0);
            if (n <= 0) return std::nullopt;
            rxBuf.append(chunk, static_cast<size_t>(n));
        }
    }

    std::vector<uint32_t> CollectBroadcastAddresses()
    {
        std::set<uint32_t> targets;
        targets.insert(0xFFFFFFFFu); // 255.255.255.255

        ULONG bufSize = 16384;
        std::vector<BYTE> buffer(bufSize);
        auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        ULONG rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                nullptr, adapters, &bufSize);
        if (rc == ERROR_BUFFER_OVERFLOW)
        {
            buffer.resize(bufSize);
            adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
            rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                    nullptr, adapters, &bufSize);
        }
        if (rc == NO_ERROR)
        {
            for (auto* a = adapters; a != nullptr; a = a->Next)
            {
                if (a->OperStatus != IfOperStatusUp) continue;
                if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
                for (auto* uni = a->FirstUnicastAddress; uni != nullptr; uni = uni->Next)
                {
                    if (!uni->Address.lpSockaddr || uni->Address.lpSockaddr->sa_family != AF_INET) continue;
                    auto* sin = reinterpret_cast<sockaddr_in*>(uni->Address.lpSockaddr);
                    uint32_t ip = ntohl(sin->sin_addr.s_addr);
                    uint8_t prefixLen = uni->OnLinkPrefixLength;
                    if (prefixLen >= 8 && prefixLen <= 30)
                    {
                        uint32_t mask = 0xFFFFFFFFu << (32 - prefixLen);
                        targets.insert((ip & mask) | ~mask);
                    }
                    else
                    {
                        targets.insert((ip & 0xFFFFFF00u) | 0xFFu);
                    }
                }
            }
        }
        return std::vector<uint32_t>(targets.begin(), targets.end());
    }
}

std::optional<Lan::DiscoveredMonitor> Lan::ParseDiscoveryReply(std::wstring const& ip, std::string_view payload)
{
    constexpr std::string_view kPrefix = "GPRO_MONITOR_V1|";
    if (payload.size() <= kPrefix.size() || payload.substr(0, kPrefix.size()) != kPrefix)
        return std::nullopt;

    std::string_view rest = payload.substr(kPrefix.size());
    size_t p1 = rest.find('|');
    if (p1 == std::string_view::npos) return std::nullopt;
    std::string portStr(rest.substr(0, p1));
    uint16_t port = kDefaultPort;
    try
    {
        int p = std::stoi(portStr);
        if (p < 1 || p > 65535) return std::nullopt;
        port = static_cast<uint16_t>(p);
    }
    catch (...)
    {
        return std::nullopt;
    }

    rest = rest.substr(p1 + 1);
    size_t p2 = rest.find('|');
    std::string_view model = (p2 == std::string_view::npos) ? rest : rest.substr(0, p2);
    std::string_view version = (p2 == std::string_view::npos) ? std::string_view{} : rest.substr(p2 + 1);

    DiscoveredMonitor item;
    item.ip = ip;
    item.port = port;
    item.model = Config::Utf8ToWide(model);
    item.version = Config::Utf8ToWide(version);
    return item;
}

std::vector<Lan::DiscoveredMonitor> Lan::DiscoverMonitors(int timeoutMs)
{
    if (!EnsureWinsock()) return {};

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return {};

    BOOL broadcast = TRUE;
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<char const*>(&broadcast), sizeof(broadcast));

    constexpr char kQuery[] = "GPRO_DISCOVER_V1";
    auto targets = CollectBroadcastAddresses();
    for (uint32_t bcast : targets)
    {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(kDiscoveryPort);
        dst.sin_addr.s_addr = htonl(bcast);
        sendto(sock, kQuery, static_cast<int>(sizeof(kQuery) - 1), 0,
            reinterpret_cast<sockaddr const*>(&dst), sizeof(dst));
    }

    std::vector<DiscoveredMonitor> found;
    std::set<std::wstring> seenIps;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::clamp(timeoutMs, 200, 5000));

    for (;;)
    {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        auto remainMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();

        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(sock, &readSet);
        timeval tv{};
        tv.tv_sec = static_cast<long>(remainMs / 1000);
        tv.tv_usec = static_cast<long>((remainMs % 1000) * 1000);

        int ready = select(0, &readSet, nullptr, nullptr, &tv);
        if (ready <= 0) break;

        char buf[512]{};
        sockaddr_in from{};
        int fromLen = sizeof(from);
        int n = recvfrom(sock, buf, sizeof(buf) - 1, 0, reinterpret_cast<sockaddr*>(&from), &fromLen);
        if (n <= 0) continue;

        char ipBuf[64]{};
        inet_ntop(AF_INET, &from.sin_addr, ipBuf, sizeof(ipBuf));
        std::wstring ipW = Config::Utf8ToWide(ipBuf);
        if (seenIps.count(ipW)) continue;

        auto parsed = ParseDiscoveryReply(ipW, std::string_view(buf, static_cast<size_t>(n)));
        if (parsed)
        {
            seenIps.insert(ipW);
            found.push_back(std::move(*parsed));
        }
    }

    closesocket(sock);
    return found;
}

struct Lan::Client::Impl
{
    struct QueuedCommand
    {
        Ble::Command command;
        std::string line;
        Completion completion;
    };

    Client* owner;
    Dispatch dispatch;

    std::mutex mutex;
    std::condition_variable cv;
    std::atomic<bool> stopping{ false };
    std::atomic<uint64_t> generation{ 0 };
    std::string host;
    uint16_t port{ kDefaultPort };
    std::string tokenUtf8;
    std::deque<QueuedCommand> queue;
    SOCKET activeSocket{ INVALID_SOCKET };
    std::thread worker;

    Impl(Client* o, Dispatch d) : owner(o), dispatch(std::move(d)) {}

    ~Impl()
    {
        Stop();
    }

    void NotifyStatus(Ble::Status status, uint64_t gen)
    {
        auto weak = owner->weak_from_this();
        dispatch([weak, status, gen] {
            if (auto self = weak.lock())
            {
                if (self->m_impl->generation.load() != gen) return;
                if (self->OnStatus) self->OnStatus(status);
            }
        });
    }

    void CompleteCommand(Completion completion, std::optional<Ble::Response> resp, uint64_t gen)
    {
        if (!completion) return;
        auto weak = owner->weak_from_this();
        dispatch([weak, completion = std::move(completion), resp = std::move(resp), gen]() mutable {
            if (auto self = weak.lock())
            {
                if (self->m_impl->generation.load() != gen) return;
                completion(std::move(resp));
            }
        });
    }

    void FailPending(uint64_t gen)
    {
        std::deque<QueuedCommand> pending;
        {
            std::lock_guard lock(mutex);
            pending.swap(queue);
        }
        for (auto& item : pending)
            CompleteCommand(std::move(item.completion), std::nullopt, gen);
    }

    void CloseActiveSocketLocked()
    {
        if (activeSocket != INVALID_SOCKET)
        {
            shutdown(activeSocket, SD_BOTH);
            closesocket(activeSocket);
            activeSocket = INVALID_SOCKET;
        }
    }

    void Start(std::wstring_view hostPort, std::wstring_view token)
    {
        Stop();
        EnsureWinsock();

        std::string h;
        uint16_t p = kDefaultPort;
        if (!ParseHostPort(hostPort, h, p))
        {
            NotifyStatus(Ble::Status::Waiting, generation.load());
            return;
        }

        auto tokenText = Config::WideToUtf8(token);
        if (!Ble::IsValidTokenUtf8(tokenText))
        {
            NotifyStatus(Ble::Status::InvalidToken, generation.load());
            return;
        }

        uint64_t gen = 0;
        {
            std::lock_guard lock(mutex);
            stopping.store(false);
            gen = ++generation;
            host = std::move(h);
            port = p;
            tokenUtf8 = std::move(tokenText);
            queue.clear();
        }
        worker = std::thread([this, gen] { WorkerLoop(gen); });
    }

    void Stop()
    {
        {
            std::lock_guard lock(mutex);
            stopping.store(true);
            ++generation;
            CloseActiveSocketLocked();
            queue.clear();
        }
        cv.notify_all();
        if (worker.joinable()) worker.join();
    }

    void Enqueue(Ble::Command command, std::string line, Completion completion)
    {
        Completion dropped{};
        uint64_t gen = 0;
        {
            std::lock_guard lock(mutex);
            gen = generation.load();
            if (stopping.load())
            {
                dropped = std::move(completion);
            }
            else
            {
                if (queue.size() >= 48)
                {
                    dropped = std::move(queue.front().completion);
                    queue.pop_front();
                }
                queue.push_back({ command, std::move(line), std::move(completion) });
            }
        }
        if (dropped) CompleteCommand(std::move(dropped), std::nullopt, gen);
        if (!stopping.load()) cv.notify_one();
    }

    void WorkerLoop(uint64_t gen)
    {
        int backoffMs = 1500;
        for (;;)
        {
            std::string h;
            uint16_t p = kDefaultPort;
            std::string token;
            {
                std::lock_guard lock(mutex);
                if (stopping.load() || generation.load() != gen) return;
                h = host;
                p = port;
                token = tokenUtf8;
            }

            NotifyStatus(Ble::Status::Connecting, gen);
            SOCKET sock = ConnectTcpTimeout(h, p, 3000, stopping);
            if (sock == INVALID_SOCKET)
            {
                FailPending(gen);
                NotifyStatus(Ble::Status::Retrying, gen);
                std::unique_lock lock(mutex);
                cv.wait_for(lock, std::chrono::milliseconds(backoffMs), [this, gen] {
                    return stopping.load() || generation.load() != gen;
                });
                backoffMs = std::min(backoffMs + 1000, 5000);
                continue;
            }

            {
                std::lock_guard lock(mutex);
                if (stopping.load() || generation.load() != gen)
                {
                    closesocket(sock);
                    return;
                }
                activeSocket = sock;
            }

            std::string rxBuf;
            rxBuf.reserve(4096);

            NotifyStatus(Ble::Status::Authenticating, gen);
            bool authOk = false;
            bool authFatal = false;
            auto clientNonce = Device::GenerateRandomHex(16);
            auto challengeLine = clientNonce ? Ble::AuthChallengeLineUtf8(*clientNonce) : std::nullopt;
            if (challengeLine && SendAll(sock, *challengeLine))
            {
                auto challengeRaw = ReadLine(sock, rxBuf);
                if (challengeRaw)
                {
                    auto challengeReply = Ble::Decode(*challengeRaw);
                    if (challengeReply && !challengeReply->ok)
                    {
                        authFatal = true;
                    }
                    else if (challengeReply && challengeReply->ok &&
                             challengeReply->command == Ble::Command::Auth &&
                             challengeReply->authNonce && challengeReply->authProof)
                    {
                        auto expectedServerProof = Ble::ComputeAuthServerProofHex(
                            token, *clientNonce, *challengeReply->authNonce);
                        if (!expectedServerProof.empty() &&
                            Ble::ConstantTimeEqual(*challengeReply->authProof, expectedServerProof))
                        {
                            auto clientProof = Ble::ComputeAuthClientProofHex(
                                token, *clientNonce, *challengeReply->authNonce);
                            auto proofLine = Ble::AuthProofLineUtf8(*clientNonce, clientProof);
                            if (proofLine && SendAll(sock, *proofLine))
                            {
                                auto proofRaw = ReadLine(sock, rxBuf);
                                if (proofRaw)
                                {
                                    auto proofReply = Ble::Decode(*proofRaw);
                                    if (proofReply && proofReply->ok && proofReply->command == Ble::Command::Auth)
                                        authOk = true;
                                    else
                                        authFatal = true;
                                }
                            }
                        }
                        else
                        {
                            authFatal = true; // Wrong token or spoofed monitor
                        }
                    }
                    else
                    {
                        authFatal = true;
                    }
                }
            }

            if (!authOk)
            {
                {
                    std::lock_guard lock(mutex);
                    CloseActiveSocketLocked();
                }
                FailPending(gen);
                if (authFatal)
                {
                    NotifyStatus(Ble::Status::AuthFailed, gen);
                    return; // Stop retrying until user updates token
                }
                NotifyStatus(Ble::Status::Retrying, gen);
                std::unique_lock lock(mutex);
                cv.wait_for(lock, std::chrono::milliseconds(backoffMs), [this, gen] {
                    return stopping.load() || generation.load() != gen;
                });
                backoffMs = std::min(backoffMs + 1000, 5000);
                continue;
            }

            backoffMs = 1500;
            NotifyStatus(Ble::Status::Ready, gen);

            // Connected & authenticated command loop
            for (;;)
            {
                QueuedCommand next{};
                bool hasCmd = false;
                {
                    std::unique_lock lock(mutex);
                    cv.wait_for(lock, std::chrono::seconds(12), [this, gen] {
                        return stopping.load() || generation.load() != gen || !queue.empty();
                    });
                    if (stopping.load() || generation.load() != gen)
                    {
                        CloseActiveSocketLocked();
                        return;
                    }
                    if (!queue.empty())
                    {
                        next = std::move(queue.front());
                        queue.pop_front();
                        hasCmd = true;
                    }
                }

                if (!hasCmd)
                {
                    // Periodic keepalive PING
                    if (!SendAll(sock, "PING\n") || !ReadLine(sock, rxBuf))
                    {
                        std::lock_guard lock(mutex);
                        CloseActiveSocketLocked();
                        break;
                    }
                    continue;
                }

                if (!SendAll(sock, next.line))
                {
                    CompleteCommand(std::move(next.completion), std::nullopt, gen);
                    std::lock_guard lock(mutex);
                    CloseActiveSocketLocked();
                    break;
                }

                auto replyRaw = ReadLine(sock, rxBuf);
                if (!replyRaw)
                {
                    CompleteCommand(std::move(next.completion), std::nullopt, gen);
                    std::lock_guard lock(mutex);
                    CloseActiveSocketLocked();
                    break;
                }

                auto decoded = Ble::Decode(*replyRaw);
                CompleteCommand(std::move(next.completion), std::move(decoded), gen);
            }

            FailPending(gen);
            NotifyStatus(Ble::Status::Retrying, gen);
            std::unique_lock lock(mutex);
            cv.wait_for(lock, std::chrono::milliseconds(backoffMs), [this, gen] {
                return stopping.load() || generation.load() != gen;
            });
        }
    }
};

Lan::Client::Client(Dispatch dispatch)
    : m_impl(std::make_unique<Impl>(this, std::move(dispatch)))
{
}

Lan::Client::~Client() = default;

void Lan::Client::Start(std::wstring_view hostPort, std::wstring_view token)
{
    m_impl->Start(hostPort, token);
}

void Lan::Client::Stop()
{
    m_impl->Stop();
}

void Lan::Client::Send(Ble::Command command, int value, Completion completion)
{
    auto line = Ble::CommandLine(command, value);
    if (!line)
    {
        if (completion) completion(std::nullopt);
        return;
    }
    m_impl->Enqueue(command, std::move(*line), std::move(completion));
}

void Lan::Client::SendRaw(Ble::Command command, std::string line, Completion completion)
{
    m_impl->Enqueue(command, std::move(line), std::move(completion));
}
