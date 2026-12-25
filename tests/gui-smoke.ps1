<#
.SYNOPSIS
    Opens the scanner window on real Windows, waits for a scan, scans again and closes it.

.DESCRIPTION
    Checks that the window keeps answering while a scan runs. Saves a screenshot. Needs a desktop session.
#>
[CmdletBinding()]
param([string]$Screenshot = "gui.png", [string]$PowerShell = "powershell.exe")

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing

$scanner = Join-Path (Split-Path -Parent $PSScriptRoot) "main.ps1"
$process = Start-Process $PowerShell -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", "`"$scanner`"" -PassThru

$scope = [System.Windows.Automation.TreeScope]
function Find-ByName {
    param($Root, [string]$Pattern)
    foreach ($element in $Root.FindAll($scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition)) {
        if ($element.Current.Name -match $Pattern) { return $element }
    }
}
function Wait-For {
    param([string]$What, [int]$Seconds, [scriptblock]$Condition)
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if ($process.HasExited) { throw "The scanner closed while waiting for: $What" }
        $value = & $Condition
        if ($value) { return $value }
        Start-Sleep -Milliseconds 200
    }
    throw "Timed out waiting for: $What"
}

try {
    $window = Wait-For "the window" 60 {
        $process.Refresh()
        $byProcess = [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $process.Id)
        [System.Windows.Automation.AutomationElement]::RootElement.FindAll($scope::Children, $byProcess) | Where-Object { $_.Current.Name -like "IT Support System Scanner*" } | Select-Object -First 1
    }

    foreach ($round in "first scan", "rescan") {
        if ($round -eq "rescan") {
            (Find-ByName $window "^RESCAN$").GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
            [void](Wait-For "the rescan to start" 10 { Find-ByName $window "^SCANNING: " })
        }
        $script:Slowest = 0
        $status = Wait-For "the $round to finish" 180 {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $found = Find-ByName $window "^STATUS: \w+ \|"
            $script:Slowest = [math]::Max($script:Slowest, $watch.ElapsedMilliseconds)
            $found
        }
        Write-Host "$round -> $($status.Current.Name) (slowest answer from the window: $script:Slowest ms)"
        if ($script:Slowest -gt 3000) { throw "The window did not answer for $script:Slowest ms during the $round." }
    }

    Start-Sleep -Milliseconds 500
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = [System.Drawing.Bitmap]::new($bounds.Width, $bounds.Height)
    [System.Drawing.Graphics]::FromImage($bitmap).CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
    $bitmap.Save((Join-Path (Get-Location) $Screenshot))

    [void]$process.CloseMainWindow()
    if (-not $process.WaitForExit(15000)) { throw "The scanner did not close." }
    Write-Host "The window opened, scanned twice and closed."
}
finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force }
}
