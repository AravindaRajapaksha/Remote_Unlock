using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.System;

/// <summary>
/// Dynamically inspects local Windows host hardware and OS metadata without hardcoding values.
/// </summary>
public sealed class WindowsSystemInfoProvider : ISystemInfoProvider
{
    private readonly AppDataPaths _paths;

    public WindowsSystemInfoProvider(AppDataPaths paths)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public LaptopSystemInfo GetSystemInfo()
    {
        string appVersion = Assembly.GetEntryAssembly()?.GetName().Version?.ToString(3) ?? "1.0.0";
        return new LaptopSystemInfo
        {
            LaptopDeviceId = GetOrCreateStableLaptopDeviceId(),
            ComputerName = Environment.MachineName,
            WindowsVersion = ResolveWindowsDisplayVersion(),
            SystemArchitecture = RuntimeInformation.OSArchitecture.ToString(),
            ApplicationVersion = appVersion,
            RuntimeFramework = RuntimeInformation.FrameworkDescription
        };
    }

    private string GetOrCreateStableLaptopDeviceId()
    {
        try
        {
            if (File.Exists(_paths.LaptopIdentityFilePath))
            {
                string existing = File.ReadAllText(_paths.LaptopIdentityFilePath).Trim();
                if (!string.IsNullOrWhiteSpace(existing))
                {
                    return existing;
                }
            }

            string id = $"win_{Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant()}";
            File.WriteAllText(_paths.LaptopIdentityFilePath, id);
            return id;
        }
        catch
        {
            return $"win_{Environment.MachineName.ToLowerInvariant()}";
        }
    }

    private static string ResolveWindowsDisplayVersion()
    {
        var osVer = Environment.OSVersion.Version;
        string edition = osVer.Build >= 22000 ? "Windows 11" : "Windows 10";

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            string? displayVersion = key?.GetValue("DisplayVersion") as string;
            string? currentBuild = key?.GetValue("CurrentBuildNumber") as string;
            object? ubr = key?.GetValue("UBR");

            string buildText = !string.IsNullOrWhiteSpace(currentBuild)
                ? (ubr is not null ? $"{currentBuild}.{ubr}" : currentBuild)
                : osVer.Build.ToString();

            return !string.IsNullOrWhiteSpace(displayVersion)
                ? $"{edition} {displayVersion} (Build {buildText})"
                : $"{edition} (Build {buildText})";
        }
        catch
        {
            return $"{edition} (Build {osVer.Build})";
        }
    }
}

/// <summary>
/// Manages optional per-user Windows sign-in launch via <c>HKCU\Software\Microsoft\Windows\CurrentVersion\Run</c>.
///
/// <para>
/// Important distinction: This launches PhoneKey AFTER the user signs in to Windows; it does NOT
/// run at the Windows lock screen or modify system authentication policies.
/// Disabled by default and only modified on explicit user action.
/// </para>
/// </summary>
public sealed class WindowsStartupManager : IStartupManager
{
    private const string RunRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupValueName = "PhoneKey";

    public bool IsLaunchOnSignInEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunRegistryPath, writable: false);
            return key?.GetValue(StartupValueName) is string value && !string.IsNullOrWhiteSpace(value);
        }
        catch
        {
            return false;
        }
    }

    public void SetLaunchOnSignIn(bool enabled)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunRegistryPath, writable: true)
            ?? Registry.CurrentUser.CreateSubKey(RunRegistryPath, writable: true);

        if (enabled)
        {
            string? processPath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(processPath))
            {
                throw new InvalidOperationException("Unable to determine current executable path for startup registration.");
            }

            key.SetValue(StartupValueName, $"\"{processPath}\" --minimized", RegistryValueKind.String);
        }
        else
        {
            key.DeleteValue(StartupValueName, throwOnMissingValue: false);
        }
    }
}
