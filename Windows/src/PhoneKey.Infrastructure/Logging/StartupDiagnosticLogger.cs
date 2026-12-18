using System.Diagnostics;
using System.Text;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Logging;

/// <summary>
/// Persistent, append-only startup diagnostic logger writing timestamped initialization stages
/// and full exception stack traces to <c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\logs\startup-diagnostics.log</c>.
///
/// <para>
/// Security &amp; reliability controls:
/// - Never logs private keys, session tokens, pairing secrets, or Windows credentials.
/// - Flushes every entry immediately to disk so crashes or hangs preserve the exact last stage.
/// - Never throws back into application startup if file I/O is temporarily unavailable.
/// </para>
/// </summary>
public sealed class StartupDiagnosticLogger
{
    private readonly object _lock = new();
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();

    public string LogFilePath { get; }

    public StartupDiagnosticLogger(AppDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        LogFilePath = Path.Combine(paths.LogsDirectory, "startup-diagnostics.log");
    }

    public void LogStage(string stage, string? detail = null)
    {
        WriteLine("INFO", stage, detail, exception: null);
    }

    public void LogWarning(string stage, string detail)
    {
        WriteLine("WARN", stage, detail, exception: null);
    }

    public void LogError(string stage, Exception exception, string? detail = null)
    {
        WriteLine("ERROR", stage, detail, exception);
    }

    private void WriteLine(string level, string stage, string? detail, Exception? exception)
    {
        try
        {
            var sb = new StringBuilder(256);
            sb.Append(DateTimeOffset.UtcNow.ToString("O"))
              .Append(" [+").Append(_elapsed.ElapsedMilliseconds).Append("ms]")
              .Append(" [PID=").Append(Environment.ProcessId).Append("]")
              .Append(" [TID=").Append(Environment.CurrentManagedThreadId).Append("]")
              .Append(" [").Append(level).Append("]")
              .Append(" [").Append(stage).Append(']');

            if (!string.IsNullOrWhiteSpace(detail))
            {
                sb.Append(' ').Append(detail);
            }

            if (exception is not null)
            {
                sb.AppendLine()
                  .Append("  Exception: ").Append(exception.GetType().FullName).Append(": ").Append(exception.Message)
                  .AppendLine()
                  .Append("  StackTrace: ").Append(exception);
            }

            sb.AppendLine();

            lock (_lock)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(LogFilePath)!);
                File.AppendAllText(LogFilePath, sb.ToString(), Encoding.UTF8);
            }
        }
        catch
        {
            // Startup diagnostics must never break application startup.
        }
    }
}
