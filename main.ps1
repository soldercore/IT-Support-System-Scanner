#requires -Version 5.1
<#
.SYNOPSIS
    IT Support System Scanner by Hammad Mir.

.DESCRIPTION
    Local Windows diagnostics and support reporting tool.
    Supports GUI and CLI operation, TXT/HTML/JSON export, privacy-safe export, health scoring,
    data-coverage reporting, self-test, and structured support findings.

.EXAMPLES
    powershell.exe -NoProfile -STA -File .\main.ps1

    powershell.exe -NoProfile -File .\main.ps1 -NoGui -ExportDirectory .\reports -Formats TXT,HTML,JSON -Anonymized

.NOTES
    - Diagnostic/read-only with respect to Windows system configuration
    - No external network calls
    - Report files and clipboard content are written only through explicit user actions
    - Best data coverage when run as Administrator
    - Privacy-safe exports are data-minimized and redacted, but should still be reviewed before sharing
#>

[CmdletBinding()]
param(
    [switch]$NoGui,

    [string]$ExportDirectory,

    [ValidateSet("TXT", "HTML", "JSON")]
    [string[]]$Formats = @("TXT"),

    [Alias("SafeShare")]
    [switch]$Anonymized,

    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($PSVersionTable.PSEdition -eq "Core" -and -not $IsWindows) {
    throw "This scanner is Windows-only."
}

$Script:UseGui = -not $NoGui

if ($Script:UseGui -and [System.Threading.Thread]::CurrentThread.GetApartmentState() -ne "STA" -and $PSCommandPath) {
    $exe = if ($PSVersionTable.PSEdition -eq "Core") { "pwsh.exe" } else { "powershell.exe" }
    $arguments = @(
        "-NoProfile",
        "-STA",
        "-File", "`"$PSCommandPath`""
    )

    if ($Anonymized) { $arguments += "-Anonymized" }
    if ($SelfTest) { $arguments += "-SelfTest" }

    Start-Process -FilePath $exe -ArgumentList $arguments
    exit
}

if ($Script:UseGui) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NativeMethods {
    [DllImport("user32.dll")]
    public static extern bool HideCaret(IntPtr hWnd);
}
"@
    [System.Windows.Forms.Application]::EnableVisualStyles()
}

# ============================================================
# CONFIG
# ============================================================

$Script:ScannerConfig = [ordered]@{
    ProductName          = "IT Support System Scanner"
    Author               = "Hammad Mir"
    Version              = "5.0.0"
    EventLookbackDays    = 3
    MaxEvents            = 20
    DiskWarningPercent   = 20
    DiskCriticalPercent  = 10
    UptimeWarningHours   = 168
    UpdateWarningDays    = 45
    OutputBaseName       = "IT-Support-System-Report"
    RunStamp             = Get-Date -Format "yyyyMMdd-HHmmss"
    ImportantServices    = @(
        @{ Name = "EventLog"; Critical = $true;  Label = "Windows Event Log" },
        @{ Name = "Winmgmt"; Critical = $true;  Label = "Windows Management Instrumentation" },
        @{ Name = "Dhcp"; Critical = $true;  Label = "DHCP Client" },
        @{ Name = "Dnscache"; Critical = $true;  Label = "DNS Client" },
        @{ Name = "LanmanWorkstation"; Critical = $true; Label = "Workstation" },
        @{ Name = "W32Time"; Critical = $false; Label = "Windows Time" },
        @{ Name = "wuauserv"; Critical = $false; Label = "Windows Update" },
        @{ Name = "BITS"; Critical = $false; Label = "Background Intelligent Transfer Service" },
        @{ Name = "WinDefend"; Critical = $false; Label = "Microsoft Defender Antivirus Service" }
    )
}

# ============================================================
# CORE MODELS
# ============================================================

function New-Check {
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet("OK", "INFO", "WARNING", "CRITICAL", "UNKNOWN")]
        [string]$Status,

        [Parameter(Mandatory)]
        [string]$Details,

        [string]$Recommendation = "",

        [string]$Category = "General"
    )

    [PSCustomObject]@{
        Category       = $Category
        Name           = $Name
        Status         = $Status
        Details        = $Details
        Recommendation = $Recommendation
    }
}

function Add-Check {
    param(
        [System.Collections.Generic.List[object]]$Checks,

        [Parameter(Mandatory)]
        [object]$Check
    )

    if ($null -eq $Checks) {
        throw "Checks list is null."
    }

    [void]$Checks.Add($Check)
}

function Invoke-SafeSection {
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [System.Collections.Generic.List[object]]$Checks,

        [Parameter(Mandatory)]
        [scriptblock]$Script
    )

    if ($null -eq $Checks) {
        throw "Checks list is null."
    }

    try {
        & $Script
    }
    catch {
        Add-Check -Checks $Checks -Check (New-Check `
            -Category "Scanner" `
            -Name $Name `
            -Status "UNKNOWN" `
            -Details "Could not collect data: $($_.Exception.Message)" `
            -Recommendation "Run as Administrator and verify that required Windows modules are available.")

        [PSCustomObject]@{
            Error   = $true
            Section = $Name
            Message = $_.Exception.Message
        }
    }
}

# ============================================================
# UTILITY
# ============================================================

function Get-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-StatusRank {
    param([string]$Status)

    switch ($Status) {
        "CRITICAL" { 5 }
        "WARNING"  { 4 }
        "UNKNOWN"  { 3 }
        "INFO"     { 2 }
        "OK"       { 1 }
        default    { 0 }
    }
}

function Get-OverallStatus {
    param([object[]]$Checks)

    if (@($Checks | Where-Object { $_.Status -eq "CRITICAL" }).Count -gt 0) { return "CRITICAL" }
    if (@($Checks | Where-Object { $_.Status -eq "WARNING" }).Count -gt 0)  { return "WARNING" }
    if (@($Checks | Where-Object { $_.Status -eq "UNKNOWN" }).Count -gt 0)  { return "UNKNOWN" }
    return "OK"
}

function Get-HealthScore {
    param([object[]]$Checks)

    $healthChecks = @($Checks | Where-Object { $_.Category -ne "Privilege" -and $_.Status -ne "UNKNOWN" })
    if ($healthChecks.Count -eq 0) { return 100 }

    $score = 100
    $score -= (@($healthChecks | Where-Object Status -eq "CRITICAL").Count * 25)
    $score -= (@($healthChecks | Where-Object Status -eq "WARNING").Count * 10)

    if ($score -lt 0) { return 0 }
    return $score
}

function Get-CoveragePercent {
    param([object[]]$Checks)

    $coverageChecks = @($Checks | Where-Object { $_.Category -ne "Privilege" })
    if ($coverageChecks.Count -eq 0) { return 100 }

    $known = @($coverageChecks | Where-Object { $_.Status -ne "UNKNOWN" }).Count
    return [math]::Round(($known / $coverageChecks.Count) * 100, 0)
}

function Get-StatusPrefix {
    param([string]$Status)

    switch ($Status) {
        "OK"       { "[OK]" }
        "INFO"     { "[INFO]" }
        "WARNING"  { "[WARN]" }
        "CRITICAL" { "[CRIT]" }
        "UNKNOWN"  { "[UNKNOWN]" }
        default    { "[?]" }
    }
}

function ConvertTo-SafeText {
    param([object]$Value)

    if ($null -eq $Value) { return "" }

    $text = [string]$Value
    $text = $text -replace "`r|`n", " "
    $text = $text.Trim()

    if ($text.Length -gt 260) {
        return $text.Substring(0, 260) + "..."
    }

    return $text
}

function Protect-ReportText {
    param(
        [Parameter(Mandatory)]
        [string]$Text,

        [Parameter(Mandatory)]
        [object]$Report
    )

    $result = $Text

    $sensitiveValues = [System.Collections.Generic.List[string]]::new()
    foreach ($value in @(
        $Report.Meta.ComputerName,
        $Report.Meta.UserName,
        $Report.Meta.UserDomain,
        $Report.Meta.Domain
    )) {
        if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
            [void]$sensitiveValues.Add([string]$value)
        }
    }

    try {
        $systemSection = Get-ReportSection -Report $Report -Name "System"
        foreach ($item in @($systemSection)) {
            if ($null -ne $item -and $item.PSObject.Properties.Name -contains "BIOSSerial" -and -not [string]::IsNullOrWhiteSpace([string]$item.BIOSSerial)) {
                [void]$sensitiveValues.Add([string]$item.BIOSSerial)
            }
        }
    }
    catch { }

    # Remove high-risk free-text patterns before token replacement so user names
    # inside paths or email addresses do not leave the rest of the identifier behind.
    $result = $result -replace '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', '[EMAIL-REDACTED]'
    $result = $result -replace '(?i)\b[A-Z]:\\Users\\[^\\\r\n]+', '[USER-PATH-REDACTED]'
    $result = $result -replace '(?i)\\\\[^\\\s]+\\[^\r\n]+', '[UNC-PATH-REDACTED]'
    $result = $result -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[IP-REDACTED]'
    $result = $result -replace '(?<![A-Fa-f0-9:])(?:(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}|::1)(?![A-Fa-f0-9:])', '[IPV6-REDACTED]'
    $result = $result -replace '\b(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}\b', '[MAC-REDACTED]'
    $result = $result -replace '\bS-\d-\d+-(\d+-){1,14}\d+\b', '[SID-REDACTED]'
    $result = $result -replace '\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b', '[GUID-REDACTED]'

    $commonIdentifiers = @("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "WORKGROUP")
    foreach ($value in @($sensitiveValues | Select-Object -Unique)) {
        if ($value.Length -lt 4 -or $commonIdentifiers -contains $value.ToUpperInvariant()) { continue }
        $escaped = [regex]::Escape($value)
        $pattern = "(?<![A-Za-z0-9_.-])$escaped(?![A-Za-z0-9_.-])"
        $result = [regex]::Replace($result, $pattern, "[REDACTED]", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    return $result
}

function Set-PropertyIfPresent {
    param(
        [object]$Object,
        [string]$Name,
        [object]$Value
    )

    if ($null -ne $Object -and $Object.PSObject.Properties.Name -contains $Name) {
        $Object.$Name = $Value
    }
}

function Get-ReportSection {
    param(
        [Parameter(Mandatory)]
        [object]$Report,
        [Parameter(Mandatory)]
        [string]$Name
    )

    if ($null -eq $Report.Sections) { return $null }

    if ($Report.Sections -is [System.Collections.IDictionary]) {
        if ($Report.Sections.Contains($Name)) { return $Report.Sections[$Name] }
        return $null
    }

    $property = $Report.Sections.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-ReportSectionNames {
    param(
        [Parameter(Mandatory)]
        [object]$Report
    )

    if ($null -eq $Report.Sections) { return @() }

    if ($Report.Sections -is [System.Collections.IDictionary]) {
        return @($Report.Sections.Keys)
    }

    return @($Report.Sections.PSObject.Properties.Name)
}

function Get-PrivacySafeReport {
    param(
        [Parameter(Mandatory)]
        [object]$Report
    )

    $safe = ($Report | ConvertTo-Json -Depth 16) | ConvertFrom-Json

    foreach ($field in @("ComputerName", "UserName", "UserDomain", "Domain", "ReportId")) {
        Set-PropertyIfPresent -Object $safe.Meta -Name $field -Value "[REDACTED]"
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "System")) {
        foreach ($field in @("ComputerName", "UserName", "Domain", "BIOSSerial")) {
            Set-PropertyIfPresent -Object $item -Name $field -Value "[REDACTED]"
        }
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "Logical Disks")) {
        Set-PropertyIfPresent -Object $item -Name "Label" -Value "[REDACTED]"
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "Network")) {
        foreach ($field in @("IPv4", "Gateway", "DNS")) {
            Set-PropertyIfPresent -Object $item -Name $field -Value "[REDACTED]"
        }
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "Network Adapters")) {
        Set-PropertyIfPresent -Object $item -Name "MacAddress" -Value "[REDACTED]"
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "Windows Updates")) {
        Set-PropertyIfPresent -Object $item -Name "InstalledBy" -Value "[REDACTED]"
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "Device Manager Problems")) {
        Set-PropertyIfPresent -Object $item -Name "Name" -Value "[REDACTED]"
        Set-PropertyIfPresent -Object $item -Name "DeviceID" -Value "[REDACTED]"
    }

    foreach ($item in @(Get-ReportSection -Report $safe -Name "Local Administrators")) {
        Set-PropertyIfPresent -Object $item -Name "Name" -Value "[REDACTED]"
    }

    foreach ($sectionName in @("Recent System Events", "Recent Application Events")) {
        foreach ($item in @(Get-ReportSection -Report $safe -Name $sectionName)) {
            Set-PropertyIfPresent -Object $item -Name "Message" -Value "[OMITTED IN SAFE-SHARE REPORT]"
        }
    }

    return $safe
}

function Get-HammadMirAsciiLogo {
@"
 _   _    _    __  __ __  __    _    ____    __  __ ___ ____
| | | |  / \  |  \/  |  \/  |  / \  |  _ \  |  \/  |_ _|  _ \
| |_| | / _ \ | |\/| | |\/| | / _ \ | | | | | |\/| || || |_) |
|  _  |/ ___ \| |  | | |  | |/ ___ \| |_| | | |  | || ||  _ <
|_| |_/_/   \_\_|  |_|_|  |_/_/   \_\|____/  |_|  |_|___|_| \_\

                 IT SUPPORT SYSTEM SCANNER
"@
}

function Get-PendingRebootEvidence {
    $evidence = [System.Collections.Generic.List[string]]::new()

    $paths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\PostRebootReporting"
    )

    foreach ($path in $paths) {
        if (Test-Path $path) { [void]$evidence.Add($path) }
    }

    $sessionManager = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"
    $pendingRename = Get-ItemProperty -Path $sessionManager -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($pendingRename -and $pendingRename.PendingFileRenameOperations) {
        [void]$evidence.Add("$sessionManager\PendingFileRenameOperations")
    }

    $computerNamePath = "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName"
    $activeName = Get-ItemProperty -Path "$computerNamePath\ActiveComputerName" -ErrorAction SilentlyContinue
    $pendingName = Get-ItemProperty -Path "$computerNamePath\ComputerName" -ErrorAction SilentlyContinue

    if ($activeName -and $pendingName -and $activeName.ComputerName -ne $pendingName.ComputerName) {
        [void]$evidence.Add("Pending computer rename")
    }

    return $evidence
}

function Get-OutputPath {
    param(
        [Parameter(Mandatory)]
        [string]$Directory,

        [Parameter(Mandatory)]
        [string]$Format,

        [switch]$Anonymized
    )

    $suffix = if ($Anonymized) { "-SafeShare" } else { "-Raw" }
    $extension = switch ($Format) {
        "TXT"  { "txt" }
        "HTML" { "html" }
        "JSON" { "json" }
    }

    Join-Path $Directory "$($Script:ScannerConfig.OutputBaseName)-$($Script:ScannerConfig.RunStamp)$suffix.$extension"
}

# ============================================================
# COLLECTOR
# ============================================================

function Get-SystemScannerReport {
    $checks = [System.Collections.Generic.List[object]]::new()
    $sections = [ordered]@{}

    $isAdmin = Get-IsAdministrator

    $meta = [ordered]@{
        ProductName       = $Script:ScannerConfig.ProductName
        Author            = $Script:ScannerConfig.Author
        Version           = $Script:ScannerConfig.Version
        GeneratedAt       = Get-Date
        ReportId          = [guid]::NewGuid().ToString()
        ComputerName      = $env:COMPUTERNAME
        UserName          = $env:USERNAME
        UserDomain        = $env:USERDOMAIN
        Domain            = ""
        IsAdministrator   = $isAdmin
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        PowerShellEdition = $PSVersionTable.PSEdition
        ProcessBitness    = if ([Environment]::Is64BitProcess) { "64-bit" } else { "32-bit" }
    }

    if ($isAdmin) {
        Add-Check $checks (New-Check -Category "Privilege" -Name "Administrator rights" -Status "OK" -Details "Scanner is running with Administrator rights.")
    }
    else {
        Add-Check $checks (New-Check -Category "Privilege" -Name "Administrator rights" -Status "INFO" -Details "Scanner is not running with Administrator rights." -Recommendation "Run as Administrator for more complete BitLocker, device, security and event data.")
    }

    $sections["System"] = Invoke-SafeSection -Name "System" -Checks $checks -Script {
        $os = Get-CimInstance Win32_OperatingSystem
        $cs = Get-CimInstance Win32_ComputerSystem
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $bios = Get-CimInstance Win32_BIOS
        $board = Get-CimInstance Win32_BaseBoard

        $meta.Domain = $cs.Domain

        $uptime = New-TimeSpan -Start $os.LastBootUpTime -End (Get-Date)
        $uptimeHours = [math]::Round($uptime.TotalHours, 1)
        $ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)

        if ($uptimeHours -gt $Script:ScannerConfig.UptimeWarningHours) {
            Add-Check $checks (New-Check -Category "System" -Name "Uptime" -Status "WARNING" -Details "$uptimeHours hours since last boot." -Recommendation "Restart before deeper troubleshooting, especially for update, driver or performance issues.")
        }
        else {
            Add-Check $checks (New-Check -Category "System" -Name "Uptime" -Status "OK" -Details "$uptimeHours hours since last boot.")
        }

        [PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            UserName     = $env:USERNAME
            Domain       = $cs.Domain
            Manufacturer = $cs.Manufacturer
            Model        = $cs.Model
            ChassisType  = $cs.PCSystemTypeEx
            OS           = $os.Caption
            OSVersion    = $os.Version
            BuildNumber  = $os.BuildNumber
            Architecture = $os.OSArchitecture
            InstallDate  = $os.InstallDate
            LastBoot     = $os.LastBootUpTime
            UptimeHours  = $uptimeHours
            CPU          = $cpu.Name
            CPUCores     = $cpu.NumberOfCores
            CPULogical   = $cpu.NumberOfLogicalProcessors
            RAMGB        = $ramGb
            BIOSVersion  = $bios.SMBIOSBIOSVersion
            BIOSSerial   = $bios.SerialNumber
            Motherboard  = "$($board.Manufacturer) $($board.Product)"
        }
    }

    $sections["Pending Reboot"] = Invoke-SafeSection -Name "Pending Reboot" -Checks $checks -Script {
        $evidence = Get-PendingRebootEvidence

        if ($evidence.Count -gt 0) {
            Add-Check $checks (New-Check -Category "System" -Name "Pending reboot" -Status "WARNING" -Details "Windows has pending reboot evidence." -Recommendation "Restart machine before continuing troubleshooting.")
            [PSCustomObject]@{ PendingReboot = $true; Evidence = ($evidence -join "; ") }
        }
        else {
            Add-Check $checks (New-Check -Category "System" -Name "Pending reboot" -Status "OK" -Details "No pending reboot evidence found.")
            [PSCustomObject]@{ PendingReboot = $false; Evidence = "None" }
        }
    }

    $sections["Graphics"] = Invoke-SafeSection -Name "Graphics" -Checks $checks -Script {
        Get-CimInstance Win32_VideoController | ForEach-Object {
            $memory = if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1GB, 2) } else { $null }

            [PSCustomObject]@{
                Name          = $_.Name
                DriverVersion = $_.DriverVersion
                AdapterRAMGB  = if ($memory) { $memory } else { "Unknown" }
                Status        = $_.Status
                Resolution    = if ($_.CurrentHorizontalResolution -and $_.CurrentVerticalResolution) {
                    "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)"
                } else {
                    "Unknown"
                }
            }
        }
    }

    $sections["Logical Disks"] = Invoke-SafeSection -Name "Logical Disks" -Checks $checks -Script {
        Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
            Sort-Object DeviceID |
            ForEach-Object {
                $freeGb = [math]::Round($_.FreeSpace / 1GB, 1)
                $totalGb = [math]::Round($_.Size / 1GB, 1)
                $freePercent = if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 0) } else { 0 }

                if ($freePercent -lt $Script:ScannerConfig.DiskCriticalPercent) {
                    Add-Check $checks (New-Check -Category "Disk" -Name "Disk space $($_.DeviceID)" -Status "CRITICAL" -Details "$freePercent% free on $($_.DeviceID)." -Recommendation "Free disk space immediately. Low disk space can break updates, profiles, apps and logging.")
                }
                elseif ($freePercent -lt $Script:ScannerConfig.DiskWarningPercent) {
                    Add-Check $checks (New-Check -Category "Disk" -Name "Disk space $($_.DeviceID)" -Status "WARNING" -Details "$freePercent% free on $($_.DeviceID)." -Recommendation "Clean up disk space soon.")
                }
                else {
                    Add-Check $checks (New-Check -Category "Disk" -Name "Disk space $($_.DeviceID)" -Status "OK" -Details "$freePercent% free on $($_.DeviceID).")
                }

                [PSCustomObject]@{
                    Drive       = $_.DeviceID
                    Label       = $_.VolumeName
                    FileSystem  = $_.FileSystem
                    FreeGB      = $freeGb
                    TotalGB     = $totalGb
                    FreePercent = "$freePercent%"
                }
            }
    }

    $sections["Physical Disk Health"] = Invoke-SafeSection -Name "Physical Disk Health" -Checks $checks -Script {
        if (-not (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
            Add-Check $checks (New-Check -Category "Disk" -Name "Physical disk health" -Status "UNKNOWN" -Details "Get-PhysicalDisk is not available.")
            return "Get-PhysicalDisk is not available."
        }

        $physicalDisks = @(Get-PhysicalDisk)

        if ($physicalDisks.Count -eq 0) {
            Add-Check $checks (New-Check -Category "Disk" -Name "Physical disk health" -Status "UNKNOWN" -Details "No physical disk data returned.")
        }

        foreach ($disk in $physicalDisks) {
            if ([string]$disk.HealthStatus -ne "Healthy") {
                Add-Check $checks (New-Check -Category "Disk" -Name "Physical disk health" -Status "CRITICAL" -Details "$($disk.FriendlyName): $($disk.HealthStatus)." -Recommendation "Take backup and investigate disk health immediately.")
            }
            else {
                Add-Check $checks (New-Check -Category "Disk" -Name "Physical disk health" -Status "OK" -Details "$($disk.FriendlyName): Healthy.")
            }
        }

        $physicalDisks | ForEach-Object {
            [PSCustomObject]@{
                FriendlyName      = $_.FriendlyName
                MediaType         = $_.MediaType
                HealthStatus      = $_.HealthStatus
                OperationalStatus = ($_.OperationalStatus -join ", ")
                SizeGB            = [math]::Round($_.Size / 1GB, 1)
            }
        }
    }

    $sections["Network"] = Invoke-SafeSection -Name "Network" -Checks $checks -Script {
        if (-not (Get-Command Get-NetIPConfiguration -ErrorAction SilentlyContinue)) {
            Add-Check $checks (New-Check -Category "Network" -Name "Network configuration" -Status "UNKNOWN" -Details "Get-NetIPConfiguration is not available.")
            return "Get-NetIPConfiguration is not available."
        }

        $configs = @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address })

        if ($configs.Count -eq 0) {
            Add-Check $checks (New-Check -Category "Network" -Name "IPv4 configuration" -Status "WARNING" -Details "No active IPv4 configuration found." -Recommendation "Check adapter, DHCP and network connection.")
        }
        else {
            Add-Check $checks (New-Check -Category "Network" -Name "IPv4 configuration" -Status "OK" -Details "$($configs.Count) active IPv4 adapter(s) found.")
        }

        $configs | ForEach-Object {
            $gateway = ($_.IPv4DefaultGateway.NextHop -join ", ")
            $dns = ($_.DNSServer.ServerAddresses -join ", ")

            if (-not $gateway) {
                Add-Check $checks (New-Check -Category "Network" -Name "Gateway $($_.InterfaceAlias)" -Status "WARNING" -Details "No IPv4 default gateway found on $($_.InterfaceAlias)." -Recommendation "Verify DHCP/static IP configuration.")
            }

            if (-not $dns) {
                Add-Check $checks (New-Check -Category "Network" -Name "DNS $($_.InterfaceAlias)" -Status "WARNING" -Details "No DNS server found on $($_.InterfaceAlias)." -Recommendation "Verify DNS configuration.")
            }

            [PSCustomObject]@{
                Interface = $_.InterfaceAlias
                IPv4      = ($_.IPv4Address.IPAddress -join ", ")
                Prefix    = ($_.IPv4Address.PrefixLength -join ", ")
                Gateway   = $gateway
                DNS       = $dns
            }
        }
    }

    $sections["Network Adapters"] = Invoke-SafeSection -Name "Network Adapters" -Checks $checks -Script {
        if (-not (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue)) {
            return "Get-NetAdapter is not available."
        }

        Get-NetAdapter | Sort-Object Name | ForEach-Object {
            [PSCustomObject]@{
                Name       = $_.Name
                Status     = $_.Status
                LinkSpeed  = $_.LinkSpeed
                MacAddress = $_.MacAddress
                Driver     = $_.DriverInformation
            }
        }
    }

    $sections["Defender"] = Invoke-SafeSection -Name "Defender" -Checks $checks -Script {
        if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
            Add-Check $checks (New-Check -Category "Security" -Name "Microsoft Defender" -Status "UNKNOWN" -Details "Defender module is not available." -Recommendation "Verify antivirus/EDR from Security Center or management tool.")
            return "Defender module not available."
        }

        $mp = Get-MpComputerStatus

        if ($mp.RealTimeProtectionEnabled) {
            Add-Check $checks (New-Check -Category "Security" -Name "Defender realtime protection" -Status "OK" -Details "Real-time protection is enabled.")
        }
        else {
            Add-Check $checks (New-Check -Category "Security" -Name "Defender realtime protection" -Status "CRITICAL" -Details "Real-time protection is disabled." -Recommendation "Enable Defender or verify active third-party EDR/AV.")
        }

        if ($mp.AntivirusSignatureLastUpdated) {
            $sigAge = (New-TimeSpan -Start $mp.AntivirusSignatureLastUpdated -End (Get-Date)).TotalDays
            if ($sigAge -gt 7) {
                Add-Check $checks (New-Check -Category "Security" -Name "Defender signatures" -Status "WARNING" -Details "Signatures are older than 7 days." -Recommendation "Update Defender signatures.")
            }
            else {
                Add-Check $checks (New-Check -Category "Security" -Name "Defender signatures" -Status "OK" -Details "Signatures are recently updated.")
            }
        }

        [PSCustomObject]@{
            AMServiceEnabled           = $mp.AMServiceEnabled
            AntivirusEnabled          = $mp.AntivirusEnabled
            RealTimeProtectionEnabled = $mp.RealTimeProtectionEnabled
            BehaviorMonitorEnabled    = $mp.BehaviorMonitorEnabled
            IoavProtectionEnabled     = $mp.IoavProtectionEnabled
            NISEnabled                = $mp.NISEnabled
            SignatureUpdated          = $mp.AntivirusSignatureLastUpdated
            QuickScanAge              = $mp.QuickScanAge
            FullScanAge               = $mp.FullScanAge
        }
    }

    $sections["Security Center Antivirus"] = Invoke-SafeSection -Name "Security Center Antivirus" -Checks $checks -Script {
        $products = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop)

        if ($products.Count -eq 0) {
            Add-Check $checks (New-Check -Category "Security" -Name "Antivirus product" -Status "WARNING" -Details "No antivirus product found in Security Center." -Recommendation "Verify AV/EDR status.")
        }
        else {
            Add-Check $checks (New-Check -Category "Security" -Name "Antivirus product" -Status "OK" -Details "$($products.Count) antivirus product(s) found in Security Center.")
        }

        $products | ForEach-Object {
            [PSCustomObject]@{
                DisplayName = $_.displayName
                Path        = $_.pathToSignedProductExe
                State       = $_.productState
            }
        }
    }

    $sections["Firewall"] = Invoke-SafeSection -Name "Firewall" -Checks $checks -Script {
        if (-not (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
            Add-Check $checks (New-Check -Category "Security" -Name "Windows Firewall" -Status "UNKNOWN" -Details "Firewall cmdlets are not available.")
            return "Firewall cmdlets are not available."
        }

        Get-NetFirewallProfile | Sort-Object Name | ForEach-Object {
            if ($_.Enabled) {
                Add-Check $checks (New-Check -Category "Security" -Name "Firewall $($_.Name)" -Status "OK" -Details "$($_.Name) profile is enabled.")
            }
            else {
                Add-Check $checks (New-Check -Category "Security" -Name "Firewall $($_.Name)" -Status "WARNING" -Details "$($_.Name) profile is disabled." -Recommendation "Verify this is intended by policy.")
            }

            [PSCustomObject]@{
                Profile               = $_.Name
                Enabled               = $_.Enabled
                DefaultInboundAction  = $_.DefaultInboundAction
                DefaultOutboundAction = $_.DefaultOutboundAction
            }
        }
    }

    $sections["BitLocker"] = Invoke-SafeSection -Name "BitLocker" -Checks $checks -Script {
        if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
            Add-Check $checks (New-Check -Category "Security" -Name "BitLocker" -Status "UNKNOWN" -Details "BitLocker cmdlet is not available.")
            return "BitLocker cmdlet is not available."
        }

        $volumes = @(Get-BitLockerVolume)

        foreach ($volume in $volumes) {
            $isOs = $volume.VolumeType -eq "OperatingSystem"

            if ($isOs -and $volume.ProtectionStatus -ne "On") {
                Add-Check $checks (New-Check -Category "Security" -Name "BitLocker OS volume" -Status "WARNING" -Details "BitLocker protection is not enabled on OS volume $($volume.MountPoint)." -Recommendation "Enable BitLocker if the machine handles work data.")
            }
            elseif ($isOs) {
                Add-Check $checks (New-Check -Category "Security" -Name "BitLocker OS volume" -Status "OK" -Details "BitLocker protection is enabled on OS volume $($volume.MountPoint).")
            }
        }

        $volumes | ForEach-Object {
            [PSCustomObject]@{
                MountPoint       = $_.MountPoint
                VolumeType       = $_.VolumeType
                ProtectionStatus = $_.ProtectionStatus
                VolumeStatus     = $_.VolumeStatus
                EncryptionMethod = $_.EncryptionMethod
                LockStatus       = $_.LockStatus
            }
        }
    }

    $sections["Windows Updates"] = Invoke-SafeSection -Name "Windows Updates" -Checks $checks -Script {
        $hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10)
        $latest = $hotfixes | Select-Object -First 1

        if ($latest -and $latest.InstalledOn) {
            $days = (New-TimeSpan -Start $latest.InstalledOn -End (Get-Date)).TotalDays

            if ($days -gt $Script:ScannerConfig.UpdateWarningDays) {
                Add-Check $checks (New-Check -Category "Updates" -Name "Latest reported hotfix" -Status "WARNING" -Details "Newest entry returned by Get-HotFix is older than $($Script:ScannerConfig.UpdateWarningDays) days: $($latest.HotFixID), $($latest.InstalledOn)." -Recommendation "Check Windows Update or the management platform. Get-HotFix does not represent every Windows update source.")
            }
            else {
                Add-Check $checks (New-Check -Category "Updates" -Name "Latest reported hotfix" -Status "OK" -Details "Recent Get-HotFix entry found: $($latest.HotFixID), $($latest.InstalledOn).")
            }
        }
        else {
            Add-Check $checks (New-Check -Category "Updates" -Name "Latest reported hotfix" -Status "UNKNOWN" -Details "Could not determine the newest Get-HotFix entry.")
        }

        $hotfixes | ForEach-Object {
            [PSCustomObject]@{
                HotFixID    = $_.HotFixID
                Description = $_.Description
                InstalledOn = $_.InstalledOn
                InstalledBy = $_.InstalledBy
            }
        }
    }

    $sections["Device Manager Problems"] = Invoke-SafeSection -Name "Device Manager Problems" -Checks $checks -Script {
        $problemDevices = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object {
            $null -ne $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0
        })

        if ($problemDevices.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Devices" -Name "Driver/device problems" -Status "WARNING" -Details "$($problemDevices.Count) device(s) have a real Device Manager error code." -Recommendation "Open Device Manager and inspect devices with non-zero ConfigManagerErrorCode.")
            $problemDevices | Select-Object Name, PNPClass, Status, ConfigManagerErrorCode, DeviceID
        }
        else {
            Add-Check $checks (New-Check -Category "Devices" -Name "Driver/device problems" -Status "OK" -Details "No devices with real Device Manager error codes found.")
            "No devices with real Device Manager error codes found."
        }
    }

    $sections["Important Services"] = Invoke-SafeSection -Name "Important Services" -Checks $checks -Script {
        foreach ($entry in $Script:ScannerConfig.ImportantServices) {
            $svc = Get-Service -Name $entry.Name -ErrorAction SilentlyContinue

            if (-not $svc) {
                Add-Check $checks (New-Check -Category "Services" -Name "Service $($entry.Name)" -Status "UNKNOWN" -Details "Service not found.")
                [PSCustomObject]@{ Name = $entry.Name; DisplayName = $entry.Label; Status = "Unknown"; StartType = "Unknown" }
                continue
            }

            if ($entry.Critical -and $svc.Status -ne "Running") {
                Add-Check $checks (New-Check -Category "Services" -Name "Service $($svc.Name)" -Status "WARNING" -Details "$($svc.DisplayName) is not running." -Recommendation "Investigate service state.")
            }

            [PSCustomObject]@{
                Name        = $svc.Name
                DisplayName = $svc.DisplayName
                Status      = $svc.Status
                StartType   = $svc.StartType
            }
        }
    }

    $sections["Local Administrators"] = Invoke-SafeSection -Name "Local Administrators" -Checks $checks -Script {
        if (-not (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue)) {
            Add-Check $checks (New-Check -Category "Security" -Name "Local administrators" -Status "UNKNOWN" -Details "Get-LocalGroupMember is not available.")
            return "Get-LocalGroupMember is not available."
        }

        $members = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop)

        if ($members.Count -gt 5) {
            Add-Check $checks (New-Check -Category "Security" -Name "Local administrators" -Status "WARNING" -Details "$($members.Count) local administrator member(s) found." -Recommendation "Review local administrator membership.")
        }
        else {
            Add-Check $checks (New-Check -Category "Security" -Name "Local administrators" -Status "INFO" -Details "$($members.Count) local administrator member(s) found.")
        }

        $members | Select-Object Name, ObjectClass, PrincipalSource
    }

    $sections["Battery"] = Invoke-SafeSection -Name "Battery" -Checks $checks -Script {
        $battery = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)

        if ($battery.Count -eq 0) {
            "No battery found. Normal for desktop PCs."
        }
        else {
            $battery | ForEach-Object {
                if ($_.EstimatedChargeRemaining -lt 15) {
                    Add-Check $checks (New-Check -Category "Battery" -Name "Battery charge" -Status "WARNING" -Details "Battery charge is $($_.EstimatedChargeRemaining)%." -Recommendation "Connect charger.")
                }

                [PSCustomObject]@{
                    Name                     = $_.Name
                    StatusCode               = $_.BatteryStatus
                    EstimatedChargeRemaining = "$($_.EstimatedChargeRemaining)%"
                    EstimatedRunTime         = $_.EstimatedRunTime
                }
            }
        }
    }

    $sections["Recent System Events"] = Invoke-SafeSection -Name "Recent System Events" -Checks $checks -Script {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = "System"
            Level     = 1, 2
            StartTime = (Get-Date).AddDays(-1 * $Script:ScannerConfig.EventLookbackDays)
        } -MaxEvents $Script:ScannerConfig.MaxEvents -ErrorAction Stop)

        if ($events.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Events" -Name "System event errors" -Status "WARNING" -Details "$($events.Count) critical/error system event(s) found in the last $($Script:ScannerConfig.EventLookbackDays) day(s)." -Recommendation "Review event source, event ID and recurring patterns.")
        }
        else {
            Add-Check $checks (New-Check -Category "Events" -Name "System event errors" -Status "OK" -Details "No critical/error system events found in lookback window.")
        }

        $events | Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message
    }

    $sections["Recent Application Events"] = Invoke-SafeSection -Name "Recent Application Events" -Checks $checks -Script {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = "Application"
            Level     = 1, 2
            StartTime = (Get-Date).AddDays(-1 * $Script:ScannerConfig.EventLookbackDays)
        } -MaxEvents $Script:ScannerConfig.MaxEvents -ErrorAction Stop)

        if ($events.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Events" -Name "Application event errors" -Status "INFO" -Details "$($events.Count) critical/error application event(s) found in the last $($Script:ScannerConfig.EventLookbackDays) day(s).")
        }
        else {
            Add-Check $checks (New-Check -Category "Events" -Name "Application event errors" -Status "OK" -Details "No critical/error application events found in lookback window.")
        }

        $events | Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message
    }

    $checksArray = @($checks)
    $overall = Get-OverallStatus -Checks $checksArray
    $score = Get-HealthScore -Checks $checksArray
    $coverage = Get-CoveragePercent -Checks $checksArray

    $counts = [ordered]@{
        OK       = (@($checksArray | Where-Object Status -eq "OK")).Count
        INFO     = (@($checksArray | Where-Object Status -eq "INFO")).Count
        WARNING  = (@($checksArray | Where-Object Status -eq "WARNING")).Count
        CRITICAL = (@($checksArray | Where-Object Status -eq "CRITICAL")).Count
        UNKNOWN  = (@($checksArray | Where-Object Status -eq "UNKNOWN")).Count
        TOTAL    = $checksArray.Count
    }

    [PSCustomObject]@{
        Meta        = [PSCustomObject]$meta
        Overall     = $overall
        HealthScore = $score
        CoveragePercent = $coverage
        Counts      = [PSCustomObject]$counts
        Checks      = $checksArray | Sort-Object @{ Expression = { Get-StatusRank $_.Status }; Descending = $true }, Category, Name
        Sections    = $sections
    }
}

# ============================================================
# RENDERING
# ============================================================

function Convert-ReportToText {
    param(
        [Parameter(Mandatory)]
        [object]$Report,

        [switch]$Anonymized
    )

    $sourceReport = $Report
    if ($Anonymized) {
        $Report = Get-PrivacySafeReport -Report $Report
    }

    $lines = [System.Collections.Generic.List[string]]::new()

    [void]$lines.Add((Get-HammadMirAsciiLogo))
    [void]$lines.Add("")
    [void]$lines.Add("============================================================")
    [void]$lines.Add(" REPORT")
    [void]$lines.Add("============================================================")
    [void]$lines.Add("Product          : $($Report.Meta.ProductName)")
    [void]$lines.Add("Author           : $($Report.Meta.Author)")
    [void]$lines.Add("Version          : $($Report.Meta.Version)")
    [void]$lines.Add("Generated        : $($Report.Meta.GeneratedAt)")
    [void]$lines.Add("Report ID        : $($Report.Meta.ReportId)")
    [void]$lines.Add("Computer         : $($Report.Meta.ComputerName)")
    [void]$lines.Add("User             : $($Report.Meta.UserName)")
    [void]$lines.Add("Domain           : $($Report.Meta.Domain)")
    [void]$lines.Add("Administrator    : $($Report.Meta.IsAdministrator)")
    [void]$lines.Add("PowerShell       : $($Report.Meta.PowerShellVersion) $($Report.Meta.PowerShellEdition)")
    [void]$lines.Add("Process          : $($Report.Meta.ProcessBitness)")
    [void]$lines.Add("Privacy mode     : $(if ($Anonymized) { 'SAFE SHARE - review before sharing' } else { 'RAW LOCAL - may contain identifying data' })")

    [void]$lines.Add("")
    [void]$lines.Add("============================================================")
    [void]$lines.Add(" HEALTH SUMMARY")
    [void]$lines.Add("============================================================")
    [void]$lines.Add("Overall status   : $($Report.Overall)")
    [void]$lines.Add("Health score     : $($Report.HealthScore)/100 (known checks)")
    [void]$lines.Add("Check coverage   : $($Report.CoveragePercent)%")
    [void]$lines.Add("Critical         : $($Report.Counts.CRITICAL)")
    [void]$lines.Add("Warnings         : $($Report.Counts.WARNING)")
    [void]$lines.Add("Unknown          : $($Report.Counts.UNKNOWN)")
    [void]$lines.Add("Info             : $($Report.Counts.INFO)")
    [void]$lines.Add("OK               : $($Report.Counts.OK)")
    [void]$lines.Add("Total checks     : $($Report.Counts.TOTAL)")

    [void]$lines.Add("")
    [void]$lines.Add("============================================================")
    [void]$lines.Add(" ACTIONABLE FINDINGS")
    [void]$lines.Add("============================================================")

    foreach ($check in $Report.Checks) {
        $prefix = Get-StatusPrefix -Status $check.Status
        [void]$lines.Add("$prefix [$($check.Category)] $($check.Name): $($check.Details)")

        if ($check.Recommendation) {
            [void]$lines.Add("      Action: $($check.Recommendation)")
        }
    }

    foreach ($sectionName in (Get-ReportSectionNames -Report $Report)) {
        [void]$lines.Add("")
        [void]$lines.Add("============================================================")
        [void]$lines.Add(" $($sectionName.ToUpper())")
        [void]$lines.Add("============================================================")

        $section = Get-ReportSection -Report $Report -Name $sectionName

        if ($null -eq $section) {
            [void]$lines.Add("No data.")
            continue
        }

        if ($section -is [string]) {
            [void]$lines.Add($section)
            continue
        }

        $items = @($section)

        foreach ($item in $items) {
            if ($item -is [string]) {
                [void]$lines.Add($item)
                continue
            }

            foreach ($prop in $item.PSObject.Properties) {
                $value = ConvertTo-SafeText -Value $prop.Value
                [void]$lines.Add(("{0,-26}: {1}" -f $prop.Name, $value))
            }

            [void]$lines.Add("")
        }
    }

    $text = $lines -join "`r`n"

    if ($Anonymized) {
        $text = Protect-ReportText -Text $text -Report $sourceReport
    }

    return $text
}

function Convert-ReportToHtml {
    param(
        [Parameter(Mandatory)]
        [object]$Report,

        [switch]$Anonymized
    )

    $sourceReport = $Report
    if ($Anonymized) {
        $Report = Get-PrivacySafeReport -Report $Report
    }

    $statusClass = switch ($Report.Overall) {
        "OK"       { "ok" }
        "WARNING"  { "warning" }
        "CRITICAL" { "critical" }
        default    { "unknown" }
    }

    $findingsRows = foreach ($check in $Report.Checks) {
        $status = [System.Net.WebUtility]::HtmlEncode($check.Status)
        $category = [System.Net.WebUtility]::HtmlEncode($check.Category)
        $name = [System.Net.WebUtility]::HtmlEncode($check.Name)
        $details = [System.Net.WebUtility]::HtmlEncode($check.Details)
        $action = [System.Net.WebUtility]::HtmlEncode($check.Recommendation)
        "<tr><td class='s-$($check.Status.ToLower())'>$status</td><td>$category</td><td>$name</td><td>$details</td><td>$action</td></tr>"
    }

    $sectionBlocks = foreach ($sectionName in (Get-ReportSectionNames -Report $Report)) {
        $section = Get-ReportSection -Report $Report -Name $sectionName
        $safeName = [System.Net.WebUtility]::HtmlEncode($sectionName)

        if ($null -eq $section) {
            "<section><h2>$safeName</h2><p>No data.</p></section>"
            continue
        }

        if ($section -is [string]) {
            $safeText = [System.Net.WebUtility]::HtmlEncode($section)
            "<section><h2>$safeName</h2><pre>$safeText</pre></section>"
            continue
        }

        $items = @($section)
        $rows = foreach ($item in $items) {
            if ($item -is [string]) {
                $safeText = [System.Net.WebUtility]::HtmlEncode($item)
                "<tr><td colspan='2'>$safeText</td></tr>"
                continue
            }

            foreach ($prop in $item.PSObject.Properties) {
                $key = [System.Net.WebUtility]::HtmlEncode($prop.Name)
                $value = [System.Net.WebUtility]::HtmlEncode((ConvertTo-SafeText -Value $prop.Value))
                "<tr><th>$key</th><td>$value</td></tr>"
            }
            "<tr class='spacer'><td colspan='2'></td></tr>"
        }

        "<section><h2>$safeName</h2><table class='kv'>$($rows -join "`n")</table></section>"
    }

    $computer = [System.Net.WebUtility]::HtmlEncode($Report.Meta.ComputerName)
    $user = [System.Net.WebUtility]::HtmlEncode($Report.Meta.UserName)
    $domain = [System.Net.WebUtility]::HtmlEncode($Report.Meta.Domain)

    if ($Anonymized) {
        $computer = "[REDACTED]"
        $user = "[REDACTED]"
        $domain = "[REDACTED]"
    }

    $html = @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>IT Support System Scanner Report</title>
<style>
:root {
    --bg: #070707;
    --panel: #111111;
    --panel2: #171717;
    --text: #eeeeee;
    --muted: #a6a6a6;
    --line: #2c2c2c;
    --cyan: #00d9ff;
    --ok: #39d353;
    --info: #58a6ff;
    --warning: #f7b731;
    --critical: #ff4d4d;
    --unknown: #b0b0b0;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", Arial, sans-serif;
}
.header {
    padding: 28px 34px;
    background: linear-gradient(90deg, #101010, #181818);
    border-bottom: 1px solid var(--line);
}
.brand {
    font-size: 26px;
    font-weight: 800;
    letter-spacing: .12em;
}
.sub {
    margin-top: 6px;
    color: var(--muted);
}
.status {
    display: inline-block;
    margin-top: 16px;
    padding: 9px 13px;
    border-radius: 10px;
    font-weight: 800;
}
.status.ok { background: rgba(57, 211, 83, .14); color: var(--ok); }
.status.warning { background: rgba(247, 183, 49, .14); color: var(--warning); }
.status.critical { background: rgba(255, 77, 77, .14); color: var(--critical); }
.status.unknown { background: rgba(176, 176, 176, .14); color: var(--unknown); }
main { padding: 28px 34px; }
.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
}
.card {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 16px;
}
.card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .08em; }
.card .value { margin-top: 8px; font-size: 24px; font-weight: 800; }
section {
    margin-top: 22px;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 14px;
    overflow: hidden;
}
h2 {
    margin: 0;
    padding: 14px 16px;
    background: var(--panel2);
    border-bottom: 1px solid var(--line);
    font-size: 15px;
    letter-spacing: .08em;
    text-transform: uppercase;
}
table { width: 100%; border-collapse: collapse; }
th, td {
    padding: 10px 12px;
    border-bottom: 1px solid var(--line);
    vertical-align: top;
    font-size: 13px;
}
th { width: 240px; color: var(--muted); text-align: left; font-weight: 600; }
.findings th { width: auto; }
.spacer td { padding: 5px; background: #0b0b0b; }
.s-ok { color: var(--ok); font-weight: 800; }
.s-info { color: var(--info); font-weight: 800; }
.s-warning { color: var(--warning); font-weight: 800; }
.s-critical { color: var(--critical); font-weight: 800; }
.s-unknown { color: var(--unknown); font-weight: 800; }
pre { white-space: pre-wrap; padding: 14px 16px; margin: 0; color: var(--text); }
</style>
</head>
<body>
<div class="header">
    <div class="brand">HAMMAD MIR</div>
    <div class="sub">IT Support System Scanner - $(if ($Anonymized) { 'SAFE-SHARE REPORT - review before sharing' } else { 'RAW LOCAL REPORT - may contain identifying data' })</div>
    <div class="status $statusClass">STATUS: $($Report.Overall) | SCORE: $($Report.HealthScore)/100 | COVERAGE: $($Report.CoveragePercent)%</div>
    <div class="sub">Health score uses known checks; coverage reflects how many checks returned usable data.</div>
</div>
<main>
    <div class="cards">
        <div class="card"><div class="label">Computer</div><div class="value">$computer</div></div>
        <div class="card"><div class="label">User</div><div class="value">$user</div></div>
        <div class="card"><div class="label">Domain</div><div class="value">$domain</div></div>
        <div class="card"><div class="label">Critical</div><div class="value">$($Report.Counts.CRITICAL)</div></div>
        <div class="card"><div class="label">Warnings</div><div class="value">$($Report.Counts.WARNING)</div></div>
        <div class="card"><div class="label">Coverage</div><div class="value">$($Report.CoveragePercent)%</div></div>
        <div class="card"><div class="label">Unknown</div><div class="value">$($Report.Counts.UNKNOWN)</div></div>
    </div>

    <section>
        <h2>Actionable Findings</h2>
        <table class="findings">
            <tr><th>Status</th><th>Category</th><th>Name</th><th>Details</th><th>Action</th></tr>
            $($findingsRows -join "`n")
        </table>
    </section>

    $($sectionBlocks -join "`n")
</main>
</body>
</html>
"@

    if ($Anonymized) {
        return Protect-ReportText -Text $html -Report $sourceReport
    }

    return $html
}

function Export-SystemScannerReport {
    param(
        [Parameter(Mandatory)]
        [object]$Report,

        [Parameter(Mandatory)]
        [string]$Directory,

        [Parameter(Mandatory)]
        [string[]]$Formats,

        [switch]$Anonymized
    )

    if (-not (Test-Path $Directory)) {
        New-Item -Path $Directory -ItemType Directory -Force | Out-Null
    }

    $written = [System.Collections.Generic.List[string]]::new()

    foreach ($format in $Formats) {
        $path = Get-OutputPath -Directory $Directory -Format $format -Anonymized:$Anonymized

        switch ($format) {
            "TXT" {
                Convert-ReportToText -Report $Report -Anonymized:$Anonymized | Out-File -FilePath $path -Encoding UTF8
            }
            "HTML" {
                Convert-ReportToHtml -Report $Report -Anonymized:$Anonymized | Out-File -FilePath $path -Encoding UTF8
            }
            "JSON" {
                if ($Anonymized) {
                    $safeReport = Get-PrivacySafeReport -Report $Report
                    $text = $safeReport | ConvertTo-Json -Depth 12
                    Protect-ReportText -Text $text -Report $Report | Out-File -FilePath $path -Encoding UTF8
                }
                else {
                    $Report | ConvertTo-Json -Depth 12 | Out-File -FilePath $path -Encoding UTF8
                }
            }
        }

        [void]$written.Add($path)
    }

    return $written
}

# ============================================================
# GUI
# ============================================================

if ($Script:UseGui) {
    function Get-StatusColor {
        param([string]$Status)

        switch ($Status) {
            "OK"       { [System.Drawing.Color]::FromArgb(57, 211, 83) }
            "INFO"     { [System.Drawing.Color]::FromArgb(88, 166, 255) }
            "WARNING"  { [System.Drawing.Color]::FromArgb(247, 183, 49) }
            "CRITICAL" { [System.Drawing.Color]::FromArgb(255, 77, 77) }
            "UNKNOWN"  { [System.Drawing.Color]::FromArgb(176, 176, 176) }
            default    { [System.Drawing.Color]::Gainsboro }
        }
    }

    function Append-RichText {
        param(
            [Parameter(Mandatory)]
            [System.Windows.Forms.RichTextBox]$Box,

            [AllowEmptyString()]
            [AllowNull()]
            [string]$Text = "",

            [Parameter(Mandatory)]
            [System.Drawing.Color]$Color,

            [bool]$NewLine = $true,

            [System.Drawing.FontStyle]$Style = [System.Drawing.FontStyle]::Regular
        )

        if ($null -eq $Text) {
            $Text = ""
        }

        $start = $Box.TextLength
        $textToAdd = $Text + $(if ($NewLine) { "`r`n" } else { "" })

        $Box.AppendText($textToAdd)

        if ($Text.Length -gt 0) {
            $Box.Select($start, $Text.Length)
            $Box.SelectionColor = $Color
            $Box.SelectionFont = New-Object System.Drawing.Font($Box.Font, $Style)
        }

        $Box.SelectionStart = $Box.TextLength
        $Box.SelectionLength = 0
        $Box.SelectionColor = $Box.ForeColor
        $Box.SelectionFont = $Box.Font
    }

    function Render-ReportInBox {
        param(
            [Parameter(Mandatory)]
            [System.Windows.Forms.RichTextBox]$Box,

            [Parameter(Mandatory)]
            [object]$Report
        )

        $Box.Clear()
        $text = Convert-ReportToText -Report $Report
        $lines = $text -split "`r?`n"
        $inLogo = $true

        foreach ($line in $lines) {
            if ([string]::IsNullOrEmpty($line)) {
                $Box.AppendText("`r`n")
                continue
            }

            if ($line -match "^=+$" -or $line.Trim() -eq "REPORT") {
                $inLogo = $false
            }

            if ($inLogo) {
                Append-RichText -Box $Box -Text $line -Color ([System.Drawing.Color]::FromArgb(0, 255, 65)) -Style ([System.Drawing.FontStyle]::Bold)
            }
            elseif ($line -match "^=+$") {
                Append-RichText -Box $Box -Text $line -Color ([System.Drawing.Color]::FromArgb(70, 70, 70))
            }
            elseif ($line -match "^\s[A-Z][A-Z ]+$") {
                Append-RichText -Box $Box -Text $line -Color ([System.Drawing.Color]::FromArgb(0, 255, 65)) -Style ([System.Drawing.FontStyle]::Bold)
            }
            elseif ($line -match "^\[OK\]") {
                Append-RichText -Box $Box -Text $line -Color (Get-StatusColor "OK")
            }
            elseif ($line -match "^\[INFO\]") {
                Append-RichText -Box $Box -Text $line -Color (Get-StatusColor "INFO")
            }
            elseif ($line -match "^\[WARN\]") {
                Append-RichText -Box $Box -Text $line -Color (Get-StatusColor "WARNING")
            }
            elseif ($line -match "^\[CRIT\]") {
                Append-RichText -Box $Box -Text $line -Color (Get-StatusColor "CRITICAL") -Style ([System.Drawing.FontStyle]::Bold)
            }
            elseif ($line -match "^\[UNKNOWN\]") {
                Append-RichText -Box $Box -Text $line -Color (Get-StatusColor "UNKNOWN")
            }
            elseif ($line -match "^\s+Action:") {
                Append-RichText -Box $Box -Text $line -Color ([System.Drawing.Color]::Khaki)
            }
            else {
                Append-RichText -Box $Box -Text $line -Color ([System.Drawing.Color]::FromArgb(220, 255, 235))
            }
        }

        $Box.SelectionStart = 0
        $Box.ScrollToCaret()
        [NativeMethods]::HideCaret($Box.Handle) | Out-Null
    }

    function Save-ReportFileDialog {
        param(
            [Parameter(Mandatory)]
            [object]$Report,

            [Parameter(Mandatory)]
            [ValidateSet("TXT", "HTML", "JSON")]
            [string]$Format,

            [switch]$Anonymized
        )

        $dialog = New-Object System.Windows.Forms.SaveFileDialog
        $dialog.InitialDirectory = [Environment]::GetFolderPath("Desktop")
        $dialog.FileName = Split-Path -Leaf (Get-OutputPath -Directory $dialog.InitialDirectory -Format $Format -Anonymized:$Anonymized)

        switch ($Format) {
            "TXT"  { $dialog.Filter = "Text file (*.txt)|*.txt" }
            "HTML" { $dialog.Filter = "HTML file (*.html)|*.html" }
            "JSON" { $dialog.Filter = "JSON file (*.json)|*.json" }
        }

        if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

        switch ($Format) {
            "TXT" {
                Convert-ReportToText -Report $Report -Anonymized:$Anonymized | Out-File -FilePath $dialog.FileName -Encoding UTF8
            }
            "HTML" {
                Convert-ReportToHtml -Report $Report -Anonymized:$Anonymized | Out-File -FilePath $dialog.FileName -Encoding UTF8
            }
            "JSON" {
                if ($Anonymized) {
                    $safeReport = Get-PrivacySafeReport -Report $Report
                    $json = $safeReport | ConvertTo-Json -Depth 12
                    Protect-ReportText -Text $json -Report $Report | Out-File -FilePath $dialog.FileName -Encoding UTF8
                }
                else {
                    $Report | ConvertTo-Json -Depth 12 | Out-File -FilePath $dialog.FileName -Encoding UTF8
                }
            }
        }

        [System.Windows.Forms.MessageBox]::Show("Report saved:`n$($dialog.FileName)", "IT Support System Scanner") | Out-Null
    }

    function Show-SystemScannerGui {
        $form = New-Object System.Windows.Forms.Form
        $form.Text = "IT Support System Scanner - Hammad Mir"
        $form.Size = New-Object System.Drawing.Size(1240, 860)
        $form.MinimumSize = New-Object System.Drawing.Size(1040, 700)
        $form.StartPosition = "CenterScreen"
        $form.BackColor = [System.Drawing.Color]::FromArgb(4, 6, 8)

        $monoFontName = "Consolas"
        foreach ($candidate in @("Cascadia Mono", "Cascadia Code", "JetBrains Mono", "Consolas")) {
            try {
                $testFont = New-Object System.Drawing.Font($candidate, 10)
                if ($testFont.Name -eq $candidate) {
                    $monoFontName = $candidate
                    break
                }
            }
            catch { }
        }

        $root = New-Object System.Windows.Forms.TableLayoutPanel
        $root.Dock = "Fill"
        $root.RowCount = 3
        $root.ColumnCount = 1
        $root.BackColor = [System.Drawing.Color]::FromArgb(4, 6, 8)
        [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 96)))
        [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100)))
        [void]$root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 64)))
        $form.Controls.Add($root)

        $header = New-Object System.Windows.Forms.Panel
        $header.Dock = "Fill"
        $header.Padding = New-Object System.Windows.Forms.Padding(22, 14, 22, 10)
        $header.BackColor = [System.Drawing.Color]::FromArgb(8, 10, 14)
        $root.Controls.Add($header, 0, 0)

        $title = New-Object System.Windows.Forms.Label
        $title.Text = "HAMMAD MIR"
        $title.ForeColor = [System.Drawing.Color]::FromArgb(235, 245, 255)
        $title.Font = New-Object System.Drawing.Font($monoFontName, 20, [System.Drawing.FontStyle]::Bold)
        $title.AutoSize = $true
        $title.Location = New-Object System.Drawing.Point(22, 14)
        $header.Controls.Add($title)

        $subtitle = New-Object System.Windows.Forms.Label
        $subtitle.Text = "SYSTEM DIAGNOSTICS // RAW LOCAL VIEW // SAFE-SHARE EXPORTS"
        $subtitle.ForeColor = [System.Drawing.Color]::FromArgb(0, 255, 65)
        $subtitle.Font = New-Object System.Drawing.Font($monoFontName, 9, [System.Drawing.FontStyle]::Regular)
        $subtitle.AutoSize = $true
        $subtitle.Location = New-Object System.Drawing.Point(25, 54)
        $header.Controls.Add($subtitle)

        $statusLabel = New-Object System.Windows.Forms.Label
        $statusLabel.Text = "STATUS: SCANNING"
        $statusLabel.ForeColor = [System.Drawing.Color]::Khaki
        $statusLabel.Font = New-Object System.Drawing.Font($monoFontName, 12, [System.Drawing.FontStyle]::Bold)
        $statusLabel.AutoSize = $true
        $statusLabel.Anchor = "Top,Right"
        $statusLabel.Location = New-Object System.Drawing.Point(650, 32)
        $header.Controls.Add($statusLabel)

        $bodyPanel = New-Object System.Windows.Forms.Panel
        $bodyPanel.Dock = "Fill"
        $bodyPanel.Padding = New-Object System.Windows.Forms.Padding(0, 10, 0, 10)
        $bodyPanel.BackColor = [System.Drawing.Color]::FromArgb(4, 6, 8)
        $root.Controls.Add($bodyPanel, 0, 1)

        $rich = New-Object System.Windows.Forms.RichTextBox
        $rich.Dock = "Fill"
        $rich.ReadOnly = $true
        $rich.BorderStyle = "None"
        $rich.BackColor = [System.Drawing.Color]::FromArgb(0, 0, 0)
        $rich.ForeColor = [System.Drawing.Color]::FromArgb(0, 255, 65)
        $rich.Font = New-Object System.Drawing.Font($monoFontName, 10)
        $rich.WordWrap = $false
        $rich.DetectUrls = $false
        $bodyPanel.Controls.Add($rich)

        $buttonPanel = New-Object System.Windows.Forms.Panel
        $buttonPanel.Dock = "Fill"
        $buttonPanel.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 10)
        $buttonPanel.BackColor = [System.Drawing.Color]::FromArgb(8, 10, 14)
        $root.Controls.Add($buttonPanel, 0, 2)

        $script:CurrentReport = $null

        function New-ScannerButton {
            param(
                [string]$Text,
                [int]$X,
                [scriptblock]$OnClick,
                [int]$Width = 120
            )

            $button = New-Object System.Windows.Forms.Button
            $button.Text = $Text
            $button.Width = $Width
            $button.Height = 36
            $button.Location = New-Object System.Drawing.Point($X, 13)
            $button.BackColor = [System.Drawing.Color]::FromArgb(13, 18, 24)
            $button.ForeColor = [System.Drawing.Color]::FromArgb(220, 255, 235)
            $button.FlatStyle = "Flat"
            $button.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(0, 255, 65)
            $button.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(18, 35, 42)
            $button.Font = New-Object System.Drawing.Font($monoFontName, 9, [System.Drawing.FontStyle]::Bold)
            $button.Add_Click($OnClick)
            $buttonPanel.Controls.Add($button)
            return $button
        }

        New-ScannerButton -Text "RESCAN" -X 12 -OnClick {
            $rich.Clear()
            Append-RichText -Box $rich -Text "Scanning system diagnostics..." -Color ([System.Drawing.Color]::Khaki)
            $form.Refresh()

            $script:CurrentReport = Get-SystemScannerReport
            $statusLabel.Text = "STATUS: $($script:CurrentReport.Overall) | SCORE: $($script:CurrentReport.HealthScore)/100 | COVERAGE: $($script:CurrentReport.CoveragePercent)%"
            $statusLabel.ForeColor = Get-StatusColor $script:CurrentReport.Overall
            Render-ReportInBox -Box $rich -Report $script:CurrentReport
        } | Out-Null

        New-ScannerButton -Text "RAW TXT" -X 142 -Width 86 -OnClick {
            if ($script:CurrentReport) { Save-ReportFileDialog -Report $script:CurrentReport -Format "TXT" }
        } | Out-Null

        New-ScannerButton -Text "RAW HTML" -X 238 -Width 94 -OnClick {
            if ($script:CurrentReport) { Save-ReportFileDialog -Report $script:CurrentReport -Format "HTML" }
        } | Out-Null

        New-ScannerButton -Text "RAW JSON" -X 342 -Width 94 -OnClick {
            if ($script:CurrentReport) { Save-ReportFileDialog -Report $script:CurrentReport -Format "JSON" }
        } | Out-Null

        New-ScannerButton -Text "SAFE TXT" -X 446 -Width 96 -OnClick {
            if ($script:CurrentReport) { Save-ReportFileDialog -Report $script:CurrentReport -Format "TXT" -Anonymized }
        } | Out-Null

        New-ScannerButton -Text "SAFE HTML" -X 552 -Width 106 -OnClick {
            if ($script:CurrentReport) { Save-ReportFileDialog -Report $script:CurrentReport -Format "HTML" -Anonymized }
        } | Out-Null

        New-ScannerButton -Text "SAFE JSON" -X 668 -Width 106 -OnClick {
            if ($script:CurrentReport) { Save-ReportFileDialog -Report $script:CurrentReport -Format "JSON" -Anonymized }
        } | Out-Null

        New-ScannerButton -Text "COPY SAFE" -X 784 -Width 120 -OnClick {
            if ($script:CurrentReport) {
                $safe = Get-PrivacySafeReport -Report $script:CurrentReport
                $summary = @()
                $summary += "IT Support System Scanner - Hammad Mir"
                $summary += "Status: $($safe.Overall)"
                $summary += "Health score: $($safe.HealthScore)/100"
                $summary += "Check coverage: $($safe.CoveragePercent)%"
                $summary += "Critical: $($safe.Counts.CRITICAL)"
                $summary += "Warnings: $($safe.Counts.WARNING)"
                $summary += "Unknown: $($safe.Counts.UNKNOWN)"
                $summary += ""
                $summary += "Findings:"
                $summary += $safe.Checks |
                    Where-Object { $_.Status -in @("CRITICAL", "WARNING", "UNKNOWN") } |
                    ForEach-Object { "$(Get-StatusPrefix $_.Status) $($_.Name): $($_.Details)" }

                $safeSummary = Protect-ReportText -Text ($summary -join "`r`n") -Report $script:CurrentReport
                [System.Windows.Forms.Clipboard]::SetText($safeSummary)
                [System.Windows.Forms.MessageBox]::Show("Privacy-safe summary copied to clipboard.", "IT Support System Scanner") | Out-Null
            }
        } | Out-Null

        $form.Add_Shown({
            Append-RichText -Box $rich -Text "Scanning system diagnostics..." -Color ([System.Drawing.Color]::Khaki)
            $form.Refresh()

            $script:CurrentReport = Get-SystemScannerReport
            $statusLabel.Text = "STATUS: $($script:CurrentReport.Overall) | SCORE: $($script:CurrentReport.HealthScore)/100 | COVERAGE: $($script:CurrentReport.CoveragePercent)%"
            $statusLabel.ForeColor = Get-StatusColor $script:CurrentReport.Overall
            Render-ReportInBox -Box $rich -Report $script:CurrentReport
        })

        [void]$form.ShowDialog()
    }
}

# ============================================================
# SELF TEST
# ============================================================

function Invoke-ScannerSelfTest {
    $failures = [System.Collections.Generic.List[string]]::new()

    foreach ($fn in @(
        "New-Check",
        "Add-Check",
        "Invoke-SafeSection",
        "Get-HealthScore",
        "Get-CoveragePercent",
        "Protect-ReportText",
        "Get-PrivacySafeReport",
        "Get-SystemScannerReport",
        "Convert-ReportToText",
        "Convert-ReportToHtml",
        "Export-SystemScannerReport"
    )) {
        if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) {
            [void]$failures.Add("Missing function: $fn")
        }
    }

    $testChecks = [System.Collections.Generic.List[object]]::new()
    Add-Check -Checks $testChecks -Check (New-Check -Name "Self test" -Status "OK" -Details "Check collection works." -Category "SelfTest")
    if ($testChecks.Count -ne 1) {
        [void]$failures.Add("Add-Check failed.")
    }

    $scoreChecks = @(
        (New-Check -Name "Known" -Status "OK" -Details "ok" -Category "System"),
        (New-Check -Name "Unavailable" -Status "UNKNOWN" -Details "unknown" -Category "System"),
        (New-Check -Name "Privilege" -Status "INFO" -Details "not elevated" -Category "Privilege")
    )
    if ((Get-HealthScore -Checks $scoreChecks) -ne 100) {
        [void]$failures.Add("Health score incorrectly penalizes UNKNOWN/privilege checks.")
    }
    if ((Get-CoveragePercent -Checks $scoreChecks) -ne 50) {
        [void]$failures.Add("Coverage calculation failed.")
    }

    $privacyReport = [PSCustomObject]@{
        Meta = [PSCustomObject]@{
            ComputerName = "TEST-PC"
            UserName = "alice"
            UserDomain = "CONTOSO"
            Domain = "contoso.local"
            ReportId = "01234567-89ab-cdef-0123-456789abcdef"
        }
        Sections = [PSCustomObject]@{
            System = [PSCustomObject]@{ ComputerName = "TEST-PC"; UserName = "alice"; Domain = "contoso.local"; BIOSSerial = "SERIAL-123" }
            "Logical Disks" = @([PSCustomObject]@{ Label = "AliceBackup" })
            Network = @([PSCustomObject]@{ IPv4 = "10.0.0.5"; Gateway = "10.0.0.1"; DNS = "10.0.0.53" })
            "Network Adapters" = @([PSCustomObject]@{ MacAddress = "AA-BB-CC-DD-EE-FF" })
            "Windows Updates" = @([PSCustomObject]@{ InstalledBy = "CONTOSO\alice" })
            "Device Manager Problems" = @([PSCustomObject]@{ Name = "Alice Headset"; DeviceID = "USB\VID_0000" })
            "Local Administrators" = @([PSCustomObject]@{ Name = "CONTOSO\alice" })
            "Recent System Events" = @([PSCustomObject]@{ Message = "C:\Users\alice\secret.txt" })
            "Recent Application Events" = @([PSCustomObject]@{ Message = "alice@example.com" })
        }
    }
    $privacyInput = "TEST-PC alice@example.com 10.0.0.5 2001:db8::1 AA-BB-CC-DD-EE-FF S-1-5-21-123-456-789-1001 01234567-89ab-cdef-0123-456789abcdef"
    $privacyOutput = Protect-ReportText -Text $privacyInput -Report $privacyReport
    foreach ($needle in @("TEST-PC", "alice@example.com", "10.0.0.5", "2001:db8::1", "AA-BB-CC-DD-EE-FF", "S-1-5-21-123-456-789-1001", "01234567-89ab-cdef-0123-456789abcdef")) {
        if ($privacyOutput -match [regex]::Escape($needle)) {
            [void]$failures.Add("Privacy scrub failed for: $needle")
        }
    }

    $safeReport = Get-PrivacySafeReport -Report $privacyReport
    $safeJson = $safeReport | ConvertTo-Json -Depth 12
    foreach ($needle in @("TEST-PC", "AliceBackup", "SERIAL-123", "10.0.0.5", "AA-BB-CC-DD-EE-FF", "CONTOSO\alice", "Alice Headset", "USB\VID_0000", "secret.txt", "alice@example.com")) {
        if ($safeJson -match [regex]::Escape($needle)) {
            [void]$failures.Add("Structured privacy-safe report leaked: $needle")
        }
    }

    if ($failures.Count -gt 0) {
        throw "Self-test failed: $($failures -join '; ')"
    }

    return "Self-test OK. Core checks, scoring and privacy scrub passed."
}

# ============================================================
# ENTRYPOINT
# ============================================================

if ($SelfTest) {
    Invoke-ScannerSelfTest | Write-Host
    exit
}

if ($NoGui) {
    $report = Get-SystemScannerReport

    if (-not $ExportDirectory) {
        $ExportDirectory = Join-Path (Get-Location) "reports"
    }

    $paths = Export-SystemScannerReport -Report $report -Directory $ExportDirectory -Formats $Formats -Anonymized:$Anonymized

    Write-Host (Get-HammadMirAsciiLogo)
    Write-Host "Status: $($report.Overall)"
    Write-Host "Health score: $($report.HealthScore)/100"
    Write-Host "Check coverage: $($report.CoveragePercent)%"
    Write-Host "Critical: $($report.Counts.CRITICAL)"
    Write-Host "Warnings: $($report.Counts.WARNING)"
    Write-Host "Unknown: $($report.Counts.UNKNOWN)"
    Write-Host ""
    Write-Host "Written files:"
    foreach ($path in $paths) {
        Write-Host "- $path"
    }
    Write-Host ""
    if ($Anonymized) {
        Write-Host "SAFE-SHARE MODE: identifying fields were minimized/redacted. Review the report before sharing."
    }
    else {
        Write-Host "RAW MODE: this report may contain identifying or sensitive device information."
    }

    exit
}

Show-SystemScannerGui
