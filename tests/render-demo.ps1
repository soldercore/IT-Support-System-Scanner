# Temporary: opens the window with simulated data and prints pictures of it to the log.
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName PresentationFramework
$source = Get-Content -Raw (Join-Path $PSScriptRoot "run-tests.ps1")
$source = $source.Substring(0, $source.IndexOf("`$env:COMPUTERNAME = "))
$source = $source -replace '\[CmdletBinding\(\)\]\s*param\(\[string\]\$ScannerPath\)', "`$ScannerPath = '$(Join-Path (Split-Path -Parent $PSScriptRoot) 'main.ps1')'"
. ([scriptblock]::Create($source))
$env:COMPUTERNAME = "DEMO-PC"; $env:USERNAME = "demo"; $env:USERDOMAIN = "DEMO-PC"

$demo = Get-Scan @{
    SystemEvents = @((New-FakeEvent "Microsoft-Windows-Kernel-Power" 41 1), (New-FakeEvent "EventLog" 6008))
    PendingPaths = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
    Devices = @([pscustomobject]@{ Name = "Camera"; PNPClass = "Camera"; Status = "Error"; ConfigManagerErrorCode = 22; DeviceID = "USB\1" })
}
$names = @(Get-ScanStepNames)
function Test-MotionAllowed { $true }
function New-BackgroundScan {
    $shell = [PowerShell]::Create()
    [void]$shell.AddScript({ param($config, $names, $report) foreach ($name in $names) { $config.CurrentSection = $name; Start-Sleep -Milliseconds 170 }; $report }).AddArgument($Script:ScannerConfig).AddArgument($names).AddArgument($demo)
    return $shell
}

$frames = New-Object System.Collections.ArrayList
$cap = @{ Window = $null; Clock = [Diagnostics.Stopwatch]::new(); Step = 0; Done = 0 }
function Get-Picture {
    param($Root, [double]$Scale)
    $b = New-Object System.Windows.Media.Imaging.RenderTargetBitmap([int]($Root.ActualWidth * $Scale), [int]($Root.ActualHeight * $Scale), (96 * $Scale), (96 * $Scale), [System.Windows.Media.PixelFormats]::Pbgra32)
    $b.Render($Root)
    $e = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
    $e.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($b))
    $m = New-Object IO.MemoryStream; $e.Save($m)
    return , $m.ToArray()
}
$camera = New-Object System.Windows.Threading.DispatcherTimer([System.Windows.Threading.DispatcherPriority]::Background)
$camera.Interval = [TimeSpan]::FromMilliseconds(50)
$camera.Add_Tick({
    if (-not $cap.Window) {
        $cap.Window = [System.Windows.Interop.HwndSource]::CurrentSources | ForEach-Object { $_.RootVisual } | Where-Object { $_ -is [System.Windows.Window] } | Select-Object -First 1
        if (-not $cap.Window) { return }
        $cap.Window.Width = 1000; $cap.Window.Height = 680; $cap.Clock.Start()
    }
    $w = $cap.Window; $root = $w.FindName("Root"); $t = $cap.Clock.ElapsedMilliseconds
    [void]$frames.Add(@($t, (Get-Picture $root 1)))
    if ($w.FindName("SaveButton").IsEnabled -and $cap.Done -eq 0) { $cap.Done = $t }
    if ($cap.Done -eq 0) { return }
    $since = $t - $cap.Done
    $click = New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)
    if ($cap.Step -eq 0 -and $since -gt 2600) { $cap.Step = 1; $script:Findings = Get-Picture $root 2; $w.FindName("PassedButton").RaiseEvent($click) }
    elseif ($cap.Step -eq 1 -and $since -gt 4600) { $cap.Step = 2; $w.FindName("Tabs").SelectedIndex = 1 }
    elseif ($cap.Step -eq 2 -and $since -gt 6200) { $script:Details = Get-Picture $root 2; $camera.Stop(); $w.Close() }
})
$camera.Start()
Show-SystemScannerGui
"PNG demo-findings " + [Convert]::ToBase64String($script:Findings)
"PNG demo-details " + [Convert]::ToBase64String($script:Details)
foreach ($f in $frames) { "FRAME $($f[0]) " + [Convert]::ToBase64String($f[1]) }
