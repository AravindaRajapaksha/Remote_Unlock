using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Ipc;

/// <summary>
/// Local Named Pipe client used by <c>PhoneKey.App</c> (status inspection &amp; Background Service Mode control)
/// and automated tests to communicate with <c>PhoneKey.Service</c> over <c>\\.\pipe\PhoneKey.AuthService.v1</c>.
/// </summary>
public sealed class SecureNamedPipeIpcClient : ISecureIpcClient
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly string _pipeName;

    public SecureNamedPipeIpcClient(string pipeName = PhoneKeyIpcConstants.AuthServicePipeName)
    {
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? PhoneKeyIpcConstants.AuthServicePipeName : pipeName;
    }

    public async Task<IpcResponseEnvelope?> SendAsync(
        IpcRequestEnvelope request,
        int timeoutMs = 1500,
        CancellationToken cancellationToken = default)
    {
        string json = JsonSerializer.Serialize(request, JsonOptions);
        return await SendRawAsync(json, timeoutMs, cancellationToken);
    }

    public async Task<IpcResponseEnvelope?> SendRawAsync(
        string rawRequestLine,
        int timeoutMs = 1500,
        CancellationToken cancellationToken = default)
    {
        using var client = new NamedPipeClientStream(
            serverName: ".",
            pipeName: _pipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        await client.ConnectAsync(timeoutMs, cts.Token).ConfigureAwait(false);

        byte[] reqBytes = Encoding.UTF8.GetBytes(rawRequestLine + "\n");
        await client.WriteAsync(reqBytes, cts.Token).ConfigureAwait(false);
        await client.FlushAsync(cts.Token).ConfigureAwait(false);

        using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);
        string? line = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(line))
        {
            return null;
        }

        return JsonSerializer.Deserialize<IpcResponseEnvelope>(line, JsonOptions);
    }

    public async Task<IpcServiceStatusPayload?> TryGetServiceStatusAsync(
        int timeoutMs = 500,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var resp = await SendAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdGetStatus
                },
                timeoutMs,
                cancellationToken).ConfigureAwait(false);

            return resp is { Ok: true } ? resp.Status : null;
        }
        catch
        {
            return null;
        }
    }
}
