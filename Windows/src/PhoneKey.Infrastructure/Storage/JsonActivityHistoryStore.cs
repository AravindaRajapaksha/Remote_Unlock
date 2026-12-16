using System.Text;
using System.Text.Json;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Storage;

/// <summary>
/// Thread-safe, bounded local activity history store for authentication and Bluetooth events.
/// </summary>
public sealed class JsonActivityHistoryStore : IActivityHistoryStore
{
    private const int DefaultMaxRetention = 500;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly AppDataPaths _paths;
    private readonly IClock _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public event EventHandler<ActivityLogEntry>? EntryRecorded;

    public JsonActivityHistoryStore(AppDataPaths paths, IClock clock)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public async Task<IReadOnlyList<ActivityLogEntry>> GetRecentAsync(
        int maxCount = DefaultMaxRetention,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var list = await LoadListLockedAsync(cancellationToken);
            return list
                .OrderByDescending(e => e.TimestampUtc)
                .Take(Math.Clamp(maxCount, 1, 2000))
                .ToList();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task RecordAsync(
        ActivityCategory category,
        ActivityOutcome outcome,
        string eventName,
        string description,
        string? deviceName = null,
        CancellationToken cancellationToken = default)
    {
        var entry = new ActivityLogEntry
        {
            EntryId = Guid.NewGuid().ToString("N")[..12],
            TimestampUtc = _clock.UtcNow,
            Category = category,
            Outcome = outcome,
            DeviceName = string.IsNullOrWhiteSpace(deviceName) ? null : deviceName.Trim(),
            EventName = eventName.Trim(),
            Description = description.Trim()
        };

        await _gate.WaitAsync(cancellationToken);
        try
        {
            var list = await LoadListLockedAsync(cancellationToken);
            list.Insert(0, entry);
            if (list.Count > DefaultMaxRetention)
            {
                list.RemoveRange(DefaultMaxRetention, list.Count - DefaultMaxRetention);
            }

            await PersistListLockedAsync(list, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }

        EntryRecorded?.Invoke(this, entry);
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await PersistListLockedAsync(new List<ActivityLogEntry>(), cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<List<ActivityLogEntry>> LoadListLockedAsync(CancellationToken ct)
    {
        if (!File.Exists(_paths.ActivityHistoryFilePath))
        {
            return new List<ActivityLogEntry>();
        }

        try
        {
            string json = await File.ReadAllTextAsync(_paths.ActivityHistoryFilePath, Encoding.UTF8, ct);
            return JsonSerializer.Deserialize<List<ActivityLogEntry>>(json, JsonOptions) ?? new List<ActivityLogEntry>();
        }
        catch
        {
            return new List<ActivityLogEntry>();
        }
    }

    private async Task PersistListLockedAsync(List<ActivityLogEntry> entries, CancellationToken ct)
    {
        string json = JsonSerializer.Serialize(entries, JsonOptions);
        string tempPath = _paths.ActivityHistoryFilePath + ".tmp";
        await File.WriteAllTextAsync(tempPath, json, Encoding.UTF8, ct);
        File.Move(tempPath, _paths.ActivityHistoryFilePath, overwrite: true);
    }
}
