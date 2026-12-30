using System.Collections.ObjectModel;
using System.Windows;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.App.ViewModels;

public sealed class ActivityHistoryViewModel : ViewModelBase
{
    private readonly IActivityHistoryStore _historyStore;
    private readonly IDesktopServiceBridge? _serviceBridge;
    private readonly List<ActivityLogEntry> _allEntries = new();

    private string _selectedCategoryFilter = "All";
    private string _searchQuery = string.Empty;
    private string _summaryText = "Loading activity history...";

    public ActivityHistoryViewModel(
        IActivityHistoryStore historyStore,
        IDesktopServiceBridge? serviceBridge = null)
    {
        _historyStore = historyStore;
        _serviceBridge = serviceBridge;
        FilteredEntries = new ObservableCollection<ActivityLogEntry>();
        CategoryOptions = new[] { "All", "System", "Internet", "Pairing", "Bluetooth", "Device", "Authentication", "Security", "Simulator" };

        RefreshCommand = new AsyncRelayCommand(LoadAsync);
        ClearHistoryCommand = new AsyncRelayCommand(ClearWithConfirmationAsync);

        _historyStore.EntryRecorded += (_, entry) => Dispatch(() =>
        {
            if (_serviceBridge?.CurrentState.OperatingMode != PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                _allEntries.Insert(0, entry);
                ApplyFilter();
            }
        });
    }

    public ObservableCollection<ActivityLogEntry> FilteredEntries { get; }
    public IReadOnlyList<string> CategoryOptions { get; }

    public string SelectedCategoryFilter
    {
        get => _selectedCategoryFilter;
        set
        {
            if (SetProperty(ref _selectedCategoryFilter, value))
            {
                ApplyFilter();
            }
        }
    }

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value))
            {
                ApplyFilter();
            }
        }
    }

    public string SummaryText { get => _summaryText; private set => SetProperty(ref _summaryText, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand ClearHistoryCommand { get; }

    public async Task LoadAsync()
    {
        bool isServiceMode = _serviceBridge?.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
        var entries = (isServiceMode ? await _serviceBridge!.GetActivityHistoryAsync(200) : null)
            ?? await _historyStore.GetRecentAsync(500);
        _allEntries.Clear();
        _allEntries.AddRange(entries);
        ApplyFilter();
    }

    private async Task ClearWithConfirmationAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "Clear all locally stored PhoneKey activity history records? This cannot be undone.",
            "Confirm Clear Activity History",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        if (_serviceBridge?.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            await _serviceBridge.ClearActivityHistoryAsync();
        }
        else
        {
            await _historyStore.ClearAsync();
        }
        _allEntries.Clear();
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        IEnumerable<ActivityLogEntry> query = _allEntries;

        if (!string.Equals(SelectedCategoryFilter, "All", StringComparison.OrdinalIgnoreCase) &&
            Enum.TryParse<ActivityCategory>(SelectedCategoryFilter, out var category))
        {
            query = query.Where(e => e.Category == category);
        }

        if (!string.IsNullOrWhiteSpace(SearchQuery))
        {
            string term = SearchQuery.Trim();
            query = query.Where(e =>
                e.EventName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Description.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                (e.DeviceName?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        FilteredEntries.Clear();
        foreach (var item in query)
        {
            FilteredEntries.Add(item);
        }

        SummaryText = $"Showing {FilteredEntries.Count} of {_allEntries.Count} recorded non-sensitive event(s) (bounded retention: 500 entries).";
    }

    private static void Dispatch(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.Invoke(action);
    }
}
