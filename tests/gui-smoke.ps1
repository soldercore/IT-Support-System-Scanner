<#
.SYNOPSIS
    Opens the scanner window on real Windows and uses it: scan, scan again, copy, save, close.

.DESCRIPTION
    Checks that the window keeps answering while a scan runs. Saves screenshots. Needs a desktop session.
#>
[CmdletBinding()]
param([string]$OutputDirectory = "gui", [string]$PowerShell = "powershell.exe")

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path $OutputDirectory).Path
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

function Invoke-Button { param([string]$Pattern) (Find-ByName $window $Pattern).GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Save-Screenshot {
    param([string]$Name)
    Start-Sleep -Milliseconds 600
    $rect = $window.Current.BoundingRectangle
    $bitmap = [System.Drawing.Bitmap]::new([int]$rect.Width, [int]$rect.Height)
    [System.Drawing.Graphics]::FromImage($bitmap).CopyFromScreen([int]$rect.X, [int]$rect.Y, 0, 0, $bitmap.Size)
    $bitmap.Save((Join-Path $OutputDirectory "$Name.png"))
}

try {
    $window = Wait-For "the window" 60 {
        $process.Refresh()
        $byProcess = [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $process.Id)
        [System.Windows.Automation.AutomationElement]::RootElement.FindAll($scope::Children, $byProcess) | Where-Object { $_.Current.Name -like "IT Support System Scanner*" } | Select-Object -First 1
    }

    foreach ($round in "first scan", "rescan") {
        if ($round -eq "rescan") {
            Invoke-Button "^Scan again$"
            [void](Wait-For "the rescan to start" 10 { Find-ByName $window "^Scanning this PC$" })
        }
        $script:Slowest = 0
        $status = Wait-For "the $round to finish" 180 {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $found = Find-ByName $window "checks returned data"
            $script:Slowest = [math]::Max($script:Slowest, $watch.ElapsedMilliseconds)
            $found
        }
        Write-Host "$round -> $($status.Current.Name) (slowest answer from the window: $script:Slowest ms)"
        if ($script:Slowest -gt 3000) { throw "The window did not answer for $script:Slowest ms during the $round." }
    }

    Save-Screenshot "findings"

    Invoke-Button "^Copy summary$"
    [void](Wait-For "the summary to be copied" 10 { Find-ByName $window "^Summary copied" })
    $copied = Get-Clipboard -Raw
    if ($copied -notmatch "Health score") { throw "The clipboard does not hold the summary." }
    if ($copied -match [regex]::Escape($env:COMPUTERNAME)) { throw "The copied summary contains the computer name." }

    $file = Join-Path $OutputDirectory "saved.html"
    Invoke-Button "^Save report"
    [void](Wait-For "the save dialog" 15 { $window.FindAll($scope::Children, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ClassName -eq "#32770" } })
    Start-Sleep -Seconds 1
    [System.Windows.Forms.SendKeys]::SendWait($file + "{ENTER}")
    [void](Wait-For "the report to be saved" 15 { Find-ByName $window "^Saved to " })
    if ((Get-Content -Raw $file) -notmatch "Safe-share report") { throw "The saved file is not a safe-share report." }

    (Find-ByName $window "^System details$").GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
    Save-Screenshot "details"

    [void]$process.CloseMainWindow()
    if (-not $process.WaitForExit(15000)) { throw "The scanner did not close." }
    Write-Host "The window opened, scanned twice, copied, saved and closed."
}
finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force }
}
