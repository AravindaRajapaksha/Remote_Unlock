#include "IpcPipeClient.h"

#include <bcrypt.h>
#include <sstream>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace phonekey::cp
{
    namespace
    {
        std::string WideToUtf8(const std::wstring& input)
        {
            if (input.empty()) return {};
            int needed = WideCharToMultiByte(CP_UTF8, 0, input.c_str(), static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
            if (needed <= 0) return {};
            std::string out(static_cast<size_t>(needed), '\0');
            WideCharToMultiByte(CP_UTF8, 0, input.c_str(), static_cast<int>(input.size()), out.data(), needed, nullptr, nullptr);
            return out;
        }

        std::wstring Utf8ToWide(const std::string& input)
        {
            if (input.empty()) return {};
            int needed = MultiByteToWideChar(CP_UTF8, 0, input.c_str(), static_cast<int>(input.size()), nullptr, 0);
            if (needed <= 0) return {};
            std::wstring out(static_cast<size_t>(needed), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, input.c_str(), static_cast<int>(input.size()), out.data(), needed);
            return out;
        }

        std::string EscapeJson(const std::string& s)
        {
            std::string out;
            out.reserve(s.size() + 8);
            for (char c : s)
            {
                switch (c)
                {
                case '\"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (static_cast<unsigned char>(c) >= 0x20)
                    {
                        out += c;
                    }
                    break;
                }
            }
            return out;
        }

        bool ExtractJsonBool(const std::string& json, const std::string& key, bool defaultValue = false)
        {
            std::string needle = "\"" + key + "\":";
            size_t pos = json.find(needle);
            if (pos == std::string::npos) return defaultValue;
            pos += needle.size();
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
            if (json.compare(pos, 4, "true") == 0) return true;
            if (json.compare(pos, 5, "false") == 0) return false;
            return defaultValue;
        }

        int ExtractJsonInt(const std::string& json, const std::string& key, int defaultValue = 0)
        {
            std::string needle = "\"" + key + "\":";
            size_t pos = json.find(needle);
            if (pos == std::string::npos) return defaultValue;
            pos += needle.size();
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
            try
            {
                return std::stoi(json.substr(pos));
            }
            catch (...)
            {
                return defaultValue;
            }
        }

        std::wstring ExtractJsonString(const std::string& json, const std::string& key)
        {
            std::string needle = "\"" + key + "\":";
            size_t pos = json.find(needle);
            if (pos == std::string::npos) return {};
            pos += needle.size();
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
            if (pos >= json.size() || json[pos] != '\"') return {};
            ++pos;

            std::string raw;
            while (pos < json.size())
            {
                char c = json[pos++];
                if (c == '\\' && pos < json.size())
                {
                    char esc = json[pos++];
                    switch (esc)
                    {
                    case '\"': raw += '\"'; break;
                    case '\\': raw += '\\'; break;
                    case 'n': raw += '\n'; break;
                    case 'r': raw += '\r'; break;
                    case 't': raw += '\t'; break;
                    default: raw += esc; break;
                    }
                }
                else if (c == '\"')
                {
                    break;
                }
                else
                {
                    raw += c;
                }
            }
            return Utf8ToWide(raw);
        }

        AuthSessionResult ParseAuthEnvelope(const std::string& responseJson)
        {
            AuthSessionResult res;
            res.ok = ExtractJsonBool(responseJson, "ok", false);
            res.errorCode = ExtractJsonString(responseJson, "errorCode");
            res.errorMessage = ExtractJsonString(responseJson, "errorMessage");
            res.requestId = ExtractJsonString(responseJson, "requestId");
            res.challengeId = ExtractJsonString(responseJson, "challengeId");
            res.targetSmartphoneName = ExtractJsonString(responseJson, "targetSmartphoneName");
            res.state = ExtractJsonString(responseJson, "state");
            res.statusTitle = ExtractJsonString(responseJson, "statusTitle");
            res.statusDetail = ExtractJsonString(responseJson, "statusDetail");
            res.remainingSeconds = ExtractJsonInt(responseJson, "remainingSeconds", 0);
            res.isInProgress = ExtractJsonBool(responseJson, "isInProgress", false);
            res.isSignatureVerified = ExtractJsonBool(responseJson, "isSignatureVerified", false);
            res.isTerminal = ExtractJsonBool(responseJson, "isTerminal", false);
            // Enforce fail-closed invariant even if an external pipe returned true:
            res.windowsUnlockAuthorized = false;
            res.windowsUnlockNotice = ExtractJsonString(responseJson, "windowsUnlockNotice");
            return res;
        }
    }

    NamedPipeIpcTransport::NamedPipeIpcTransport(std::wstring pipePath, DWORD timeoutMs)
        : _pipePath(std::move(pipePath))
        , _timeoutMs(timeoutMs)
    {
    }

    std::wstring NamedPipeIpcTransport::GenerateSessionBindingNonceHex()
    {
        unsigned char bytes[24] = {};
        if (BCryptGenRandom(nullptr, bytes, static_cast<ULONG>(sizeof(bytes)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        {
            return {};
        }

        static constexpr wchar_t kHex[] = L"0123456789abcdef";
        std::wstring out;
        out.reserve(sizeof(bytes) * 2);
        for (unsigned char b : bytes)
        {
            out.push_back(kHex[(b >> 4) & 0x0F]);
            out.push_back(kHex[b & 0x0F]);
        }
        return out;
    }

    bool NamedPipeIpcTransport::SendJsonLine(const std::string& requestJson, std::string& responseJson, std::wstring& errorOut)
    {
        if (!WaitNamedPipeW(_pipePath.c_str(), _timeoutMs))
        {
            errorOut = L"PhoneKey Background Service is unavailable or not running.";
            return false;
        }

        HANDLE hPipe = CreateFileW(
            _pipePath.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            nullptr);

        if (hPipe == INVALID_HANDLE_VALUE)
        {
            errorOut = L"Access denied or unable to connect to PhoneKey Background Service IPC pipe.";
            return false;
        }

        std::string payload = requestJson + "\n";
        DWORD bytesWritten = 0;
        BOOL writeOk = WriteFile(
            hPipe,
            payload.data(),
            static_cast<DWORD>(payload.size()),
            &bytesWritten,
            nullptr);

        if (!writeOk || bytesWritten != payload.size())
        {
            CloseHandle(hPipe);
            errorOut = L"Failed to transmit IPC request to PhoneKey Background Service.";
            return false;
        }

        std::string accum;
        accum.reserve(1024);
        char chunk[512];
        DWORD bytesRead = 0;
        while (accum.size() < kMaxIpcResponseBytes)
        {
            BOOL readOk = ReadFile(hPipe, chunk, sizeof(chunk), &bytesRead, nullptr);
            if (!readOk || bytesRead == 0)
            {
                break;
            }
            accum.append(chunk, bytesRead);
            if (accum.find('\n') != std::string::npos)
            {
                break;
            }
        }

        CloseHandle(hPipe);

        if (accum.empty())
        {
            errorOut = L"PhoneKey Background Service closed the IPC connection without a response.";
            return false;
        }

        size_t newlinePos = accum.find('\n');
        responseJson = (newlinePos == std::string::npos) ? accum : accum.substr(0, newlinePos);
        return true;
    }

    ServiceStatusResult NamedPipeIpcTransport::GetServiceStatus()
    {
        ServiceStatusResult res;
        std::string resp;
        std::wstring err;
        if (!SendJsonLine("{\"protocolVersion\":1,\"command\":\"GET_STATUS\"}", resp, err))
        {
            res.ok = false;
            res.errorCode = L"SERVICE_UNAVAILABLE";
            res.errorMessage = err;
            res.blockingReason = err;
            return res;
        }

        res.ok = ExtractJsonBool(resp, "ok", false);
        res.errorCode = ExtractJsonString(resp, "errorCode");
        res.errorMessage = ExtractJsonString(resp, "errorMessage");
        res.serviceRunning = ExtractJsonBool(resp, "serviceRunning", false);
        res.webSocketAuthenticated = ExtractJsonBool(resp, "isWebSocketAuthenticated", false);
        res.readyForLiveAuth = ExtractJsonBool(resp, "readyForLiveAuthentication", false);
        res.primarySmartphoneOnline = ExtractJsonBool(resp, "primarySmartphoneOnline", false);
        res.windowsUnlockImplemented = false;
        res.internetState = ExtractJsonString(resp, "internetState");
        res.primarySmartphoneId = ExtractJsonString(resp, "primarySmartphoneDeviceId");
        res.primarySmartphoneName = ExtractJsonString(resp, "primarySmartphoneName");
        res.blockingReason = ExtractJsonString(resp, "blockingReason");
        return res;
    }

    AuthSessionResult NamedPipeIpcTransport::RequestAuthentication(
        const std::wstring& windowsAccountSid,
        DWORD windowsSessionId,
        const std::wstring& sessionBindingNonce,
        const std::wstring& targetSmartphoneDeviceId)
    {
        std::ostringstream oss;
        oss << "{\"protocolVersion\":1,\"command\":\"REQUEST_AUTH\""
            << ",\"windowsAccountSid\":\"" << EscapeJson(WideToUtf8(windowsAccountSid)) << "\""
            << ",\"windowsSessionId\":" << windowsSessionId
            << ",\"sessionBindingNonce\":\"" << EscapeJson(WideToUtf8(sessionBindingNonce)) << "\""
            << ",\"purpose\":\"WORKSTATION_UNLOCK\"";
        if (!targetSmartphoneDeviceId.empty())
        {
            oss << ",\"targetSmartphoneDeviceId\":\"" << EscapeJson(WideToUtf8(targetSmartphoneDeviceId)) << "\"";
        }
        oss << "}";

        std::string resp;
        std::wstring err;
        if (!SendJsonLine(oss.str(), resp, err))
        {
            AuthSessionResult fail;
            fail.ok = false;
            fail.errorCode = L"SERVICE_UNAVAILABLE";
            fail.errorMessage = err;
            fail.statusTitle = L"Service Disconnected";
            fail.statusDetail = err;
            fail.isTerminal = true;
            return fail;
        }

        return ParseAuthEnvelope(resp);
    }

    AuthSessionResult NamedPipeIpcTransport::GetAuthenticationStatus(
        const std::wstring& requestId,
        const std::wstring& windowsAccountSid,
        DWORD windowsSessionId,
        const std::wstring& sessionBindingNonce)
    {
        std::ostringstream oss;
        oss << "{\"protocolVersion\":1,\"command\":\"GET_AUTH_STATUS\""
            << ",\"requestId\":\"" << EscapeJson(WideToUtf8(requestId)) << "\""
            << ",\"windowsAccountSid\":\"" << EscapeJson(WideToUtf8(windowsAccountSid)) << "\""
            << ",\"windowsSessionId\":" << windowsSessionId
            << ",\"sessionBindingNonce\":\"" << EscapeJson(WideToUtf8(sessionBindingNonce)) << "\"}";

        std::string resp;
        std::wstring err;
        if (!SendJsonLine(oss.str(), resp, err))
        {
            AuthSessionResult fail;
            fail.ok = false;
            fail.errorCode = L"SERVICE_DISCONNECTED";
            fail.errorMessage = err;
            fail.statusTitle = L"Service Disconnected";
            fail.statusDetail = err;
            fail.isTerminal = true;
            return fail;
        }

        return ParseAuthEnvelope(resp);
    }

    AuthSessionResult NamedPipeIpcTransport::CancelAuthentication(
        const std::wstring& requestId,
        const std::wstring& windowsAccountSid,
        DWORD windowsSessionId,
        const std::wstring& sessionBindingNonce,
        const std::wstring& cancelReason)
    {
        std::ostringstream oss;
        oss << "{\"protocolVersion\":1,\"command\":\"CANCEL_AUTH\""
            << ",\"requestId\":\"" << EscapeJson(WideToUtf8(requestId)) << "\""
            << ",\"windowsAccountSid\":\"" << EscapeJson(WideToUtf8(windowsAccountSid)) << "\""
            << ",\"windowsSessionId\":" << windowsSessionId
            << ",\"sessionBindingNonce\":\"" << EscapeJson(WideToUtf8(sessionBindingNonce)) << "\""
            << ",\"cancelReason\":\"" << EscapeJson(WideToUtf8(cancelReason)) << "\"}";

        std::string resp;
        std::wstring err;
        if (!SendJsonLine(oss.str(), resp, err))
        {
            AuthSessionResult fail;
            fail.ok = false;
            fail.errorCode = L"SERVICE_DISCONNECTED";
            fail.errorMessage = err;
            fail.statusTitle = L"Cancelled (Service Offline)";
            fail.statusDetail = err;
            fail.isTerminal = true;
            return fail;
        }

        return ParseAuthEnvelope(resp);
    }
}
