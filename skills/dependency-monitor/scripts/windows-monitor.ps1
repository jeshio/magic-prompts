$ErrorActionPreference = 'Stop'
$Request = $env:MAKE_SAFE_DESKTOP_REQUEST | ConvertFrom-Json
$Description = 'Make Safe dependency monitor (managed by the Make Safe plugin)'
$TaskPath = '\'

function Get-MonitorTask {
    Get-ScheduledTask -TaskName $Request.taskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
}

function Check-MonitorTaskOwner($Task) {
    if ($Task -and $Task.Description -ne $Description) {
        throw "An unrelated scheduled task is already named $($Request.taskName)."
    }
}

function Install-NotificationShortcut {
    $programs = [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)
    if (-not $programs) {
        throw 'Make Safe needs a Windows user session with a Start menu.'
    }
    $shortcutPath = Join-Path $programs "$($Request.taskName).lnk"
    $identityPath = "HKCU:\Software\Classes\AppUserModelId\$($Request.appId)"
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    if ((Test-Path -LiteralPath $shortcutPath) -and $shortcut.Description -ne $Description) {
        throw "An unrelated shortcut is already named $shortcutPath."
    }
    if ((Test-Path -LiteralPath $identityPath) -and $shortcut.TargetPath -eq $Request.execute -and
        $shortcut.Arguments -eq $Request.arguments -and $shortcut.Description -eq $Description) {
        return
    }

    $shortcut.TargetPath = $Request.execute
    $shortcut.Arguments = $Request.arguments
    $shortcut.Description = $Description
    $shortcut.Save()
    # The legacy desktop toast API requires a Start menu shortcut with System.AppUserModel.ID.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class MakeSafeShortcut {
    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink { }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PropertyKey {
        public Guid Format;
        public uint Id;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CountedArray {
        public uint Count;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct PropVariant {
        [FieldOffset(0)] public ushort Type;
        [FieldOffset(8)] public IntPtr StringValue;
        // The array member gives the union its native size on 32- and 64-bit Windows.
        [FieldOffset(8)] private CountedArray ArrayValue;
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore {
        void GetCount(out uint count);
        void GetAt(uint index, out PropertyKey key);
        void GetValue(ref PropertyKey key, out PropVariant value);
        void SetValue(ref PropertyKey key, ref PropVariant value);
        void Commit();
    }

    public static void SetAppId(string shortcutPath, string appId) {
        object link = new ShellLink();
        var file = (IPersistFile)link;
        file.Load(shortcutPath, 2); // STGM_READWRITE
        var store = (IPropertyStore)link;
        var key = new PropertyKey { Format = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), Id = 5 };
        var value = new PropVariant { Type = 31, StringValue = Marshal.StringToCoTaskMemUni(appId) };
        try {
            store.SetValue(ref key, ref value);
            store.Commit();
            file.Save(shortcutPath, true);
        } finally {
            Marshal.FreeCoTaskMem(value.StringValue);
            Marshal.FinalReleaseComObject(link);
        }
    }
}
'@
    [MakeSafeShortcut]::SetAppId($shortcutPath, $Request.appId)
    if (-not (Test-Path -LiteralPath $identityPath)) {
        New-Item -Path $identityPath -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $identityPath -Name 'DisplayName' -Value 'Make Safe' -PropertyType String -Force | Out-Null
}

switch ($Request.mode) {
    'status' {
        $task = Get-MonitorTask
        Check-MonitorTaskOwner $task
        @{ active = [bool]($task -and $task.State -ne 'Disabled') } | ConvertTo-Json -Compress
    }
    'schedule' {
        $task = Get-MonitorTask
        Check-MonitorTaskOwner $task
        if ($task -and $task.Actions.Count -eq 1 -and $task.Actions[0].Arguments -eq $Request.arguments -and
            ($task.Actions[0].Execute -eq $Request.execute -or (Test-Path -LiteralPath $task.Actions[0].Execute -PathType Leaf))) {
            if ($task.State -eq 'Disabled') {
                Enable-ScheduledTask -TaskName $Request.taskName -TaskPath $TaskPath | Out-Null
            }
        } else {
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
            $action = New-ScheduledTaskAction -Execute $Request.execute -Argument $Request.arguments
            $time = (Get-Date).Date.AddHours([int]$Request.hour)
            $trigger = New-ScheduledTaskTrigger -Daily -At $time
            $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
                -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
            Register-ScheduledTask -TaskName $Request.taskName -TaskPath $TaskPath -Description $Description `
                -Principal $principal -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
        }
    }
    'notify' {
        if ($Request.prepare) {
            Install-NotificationShortcut
        }
        $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $null = [Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
        $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($Request.appId)
        if ($notifier.Setting.ToString() -ne 'Enabled') {
            throw "Windows notifications for Make Safe are $($notifier.Setting). Check Windows notification settings."
        }
        $title = [Security.SecurityElement]::Escape($Request.title)
        $message = [Security.SecurityElement]::Escape($Request.message)
        $document = New-Object Windows.Data.Xml.Dom.XmlDocument
        $document.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$title</text><text>$message</text></binding></visual></toast>")
        $notifier.Show([Windows.UI.Notifications.ToastNotification]::new($document))
    }
    default { throw 'Unknown Make Safe desktop operation.' }
}
