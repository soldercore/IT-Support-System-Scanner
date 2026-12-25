#requires -Version 5.1

<#
.SYNOPSIS
    IT Support System Scanner by Hammad Mir.

.DESCRIPTION
    Local Windows diagnostics and support reporting tool.
    Supports GUI and CLI operation, TXT/HTML/JSON export, privacy-safe export, health scoring,
    data-coverage reporting, self-test, and structured support findings.

.EXAMPLE
    powershell.exe -NoProfile -STA -File .\main.ps1

.EXAMPLE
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

    # TXT, HTML and/or JSON. Checked in Resolve-ExportFormats: "powershell.exe -File" passes TXT,HTML as one string.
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

$Script:UseGui = -not $NoGui -and -not $SelfTest

if ($Script:UseGui -and [System.Threading.Thread]::CurrentThread.GetApartmentState() -ne "STA" -and $PSCommandPath) {
    $exe = if ($PSVersionTable.PSEdition -eq "Core") { "pwsh.exe" } else { "powershell.exe" }
    $arguments = @(
        "-NoProfile",
        "-STA",
        "-File", "`"$PSCommandPath`""
    )

    if ($Anonymized) { $arguments += "-Anonymized" }

    Start-Process -FilePath $exe -ArgumentList $arguments
    exit
}

if ($Script:UseGui) {
    Add-Type -AssemblyName PresentationFramework
}

# ============================================================
# CONFIG
# ============================================================

$Script:ScannerConfig = [ordered]@{
    ProductName          = "IT Support System Scanner"
    Author               = "Hammad Mir"
    Version              = "5.1.0"
    EventLookbackDays    = 3
    MaxEvents            = 20
    MaxEventsScanned     = 200
    DiskWarningPercent   = 20
    DiskCriticalPercent  = 10
    UptimeWarningHours   = 168
    UpdateWarningDays    = 45
    OutputBaseName       = "IT-Support-System-Report"
    RunStamp             = Get-Date -Format "yyyyMMdd-HHmmss"
    CurrentSection       = ""
    # System log errors that point to a real fault. Most other errors also occur on healthy machines.
    SignificantEvents    = @(
        @{ Provider = "Microsoft-Windows-Kernel-Power"; Ids = @(41); Label = "unexpected shutdown" },
        @{ Provider = "EventLog"; Ids = @(6008); Label = "unexpected shutdown" },
        @{ Provider = "Microsoft-Windows-WER-SystemErrorReporting"; Ids = @(1001); Label = "blue screen" },
        @{ Provider = "disk"; Ids = @(7, 11, 51); Label = "disk error" },
        @{ Provider = "Ntfs"; Ids = @(55); Label = "file system error" },
        @{ Provider = "Microsoft-Windows-Ntfs"; Ids = @(55); Label = "file system error" },
        @{ Provider = "Microsoft-Windows-WHEA-Logger"; Ids = @(1, 18, 20, 46, 47); Label = "hardware error" }
    )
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

    # The window reads this while a scan is running.
    $Script:ScannerConfig.CurrentSection = $Name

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
    # A few answers say little about the machine, so a mostly blocked scan gets no score instead of a high one.
    if ($healthChecks.Count -eq 0 -or (Get-CoveragePercent -Checks $Checks) -lt 50) { return $null }

    $score = 100
    $score -= (@($healthChecks | Where-Object Status -eq "CRITICAL").Count * 25)
    $score -= (@($healthChecks | Where-Object Status -eq "WARNING").Count * 10)

    if ($score -lt 0) { return 0 }
    return $score
}

function Format-HealthScore {
    param([object]$Score)

    if ($null -eq $Score) { return "n/a" }
    return "$Score/100"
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
    # Eight groups, or fewer with "::". Anything looser also matches clock times such as 12:34:56.
    $result = $result -replace '(?<![A-Za-z0-9:])(?:(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4})*)?::[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4})*|[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4})*::)(?![A-Za-z0-9:])', '[IPV6-REDACTED]'
    $result = $result -replace '\b(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}\b', '[MAC-REDACTED]'
    $result = $result -replace '\bS-\d-\d+-(\d+-){1,14}\d+\b', '[SID-REDACTED]'
    $result = $result -replace '\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b', '[GUID-REDACTED]'

    $commonIdentifiers = @("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "WORKGROUP")
    foreach ($value in @($sensitiveValues | Select-Object -Unique)) {
        if ($value.Length -lt 2 -or $commonIdentifiers -contains $value.ToUpperInvariant()) { continue }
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

# Copies report data as plain text and numbers, so every export shows the same values. Without this, JSON
# gets numbers in place of names such as "Running". With ProtectFor, each text is redacted before it is
# encoded as JSON or HTML; redacting afterwards can miss escaped text or damage the file.
function ConvertTo-PlainData {
    param(
        [object]$Value,
        [object]$ProtectFor
    )

    if ($null -eq $Value) { return $null }

    if ($Value -is [string]) {
        if ($null -ne $ProtectFor -and $Value.Length -gt 0) { return Protect-ReportText -Text $Value -Report $ProtectFor }
        return [string]$Value
    }

    if ($Value -is [datetime]) { return $Value.ToString("yyyy-MM-dd HH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [ValueType] -and $Value -isnot [enum] -and ($Value.GetType().IsPrimitive -or $Value -is [decimal])) { return $Value }

    # Fixed words the report relies on, and version numbers that look like IP addresses.
    $keepAsIs = @("Overall", "Status", "Category", "Version", "PowerShellVersion", "OSVersion", "BIOSVersion", "DriverVersion")

    $isDictionary = $Value -is [System.Collections.IDictionary]
    if ($isDictionary -or $Value -is [System.Management.Automation.PSCustomObject]) {
        $names = if ($isDictionary) { @($Value.Keys) } else { @($Value.PSObject.Properties | ForEach-Object { $_.Name }) }
        $copy = [ordered]@{}
        foreach ($name in $names) {
            $protect = if ($keepAsIs -contains $name) { $null } else { $ProtectFor }
            $item = ConvertTo-PlainData -Value $Value.$name -ProtectFor $protect
            # Windows PowerShell 5.1 writes a wrapped array to JSON as { "value": [...], "Count": n }.
            if ($item -is [array]) { $item = $item.PSObject.BaseObject }
            $copy[$name] = $item
        }
        if ($isDictionary) { return $copy }
        return [PSCustomObject]$copy
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) { [void]$items.Add((ConvertTo-PlainData -Value $item -ProtectFor $ProtectFor)) }
        return , $items.ToArray()
    }

    return ConvertTo-PlainData -Value ([string]$Value) -ProtectFor $ProtectFor
}

function Get-PrivacySafeReport {
    param(
        [Parameter(Mandatory)]
        [object]$Report
    )

    $safe = ConvertTo-PlainData -Value $Report -ProtectFor $Report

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

function Resolve-ExportFormats {
    param([string[]]$Formats)

    $resolved = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in @($Formats)) {
        foreach ($name in ($entry -split ",")) {
            $format = $name.Trim().ToUpperInvariant()
            if ($format -eq "") { continue }
            if (@("TXT", "HTML", "JSON") -notcontains $format) { throw "Unknown export format '$format'. Use TXT, HTML or JSON." }
            if (-not $resolved.Contains($format)) { [void]$resolved.Add($format) }
        }
    }

    if ($resolved.Count -eq 0) { throw "No export format given. Use TXT, HTML or JSON." }
    return $resolved.ToArray()
}

# Errors from an event log. Windows reports "nothing matched" as an error, which here means a clean log.
function Get-EventErrors {
    param([Parameter(Mandatory)][string]$LogName)

    try {
        Get-WinEvent -FilterHashtable @{
            LogName   = $LogName
            Level     = 1, 2
            StartTime = (Get-Date).AddDays(-1 * $Script:ScannerConfig.EventLookbackDays)
        } -MaxEvents $Script:ScannerConfig.MaxEventsScanned -ErrorAction Stop
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") { throw }
    }
}

# What a known fault event means, or nothing for ordinary errors.
function Get-SignificantEventLabel {
    param([object]$LogEvent)

    foreach ($rule in $Script:ScannerConfig.SignificantEvents) {
        if ($LogEvent.ProviderName -eq $rule.Provider -and $rule.Ids -contains $LogEvent.Id) { return $rule.Label }
    }
}

# IPv4 settings for each active adapter. Read from CIM, because Get-NetIPConfiguration fails for the whole
# machine when Windows lists the same adapter twice.
function Get-IPv4Configuration {
    $names = @{}
    foreach ($adapter in @(Get-CimInstance Win32_NetworkAdapter)) {
        if ($adapter.NetConnectionID) { $names[[int]$adapter.InterfaceIndex] = $adapter.NetConnectionID }
    }

    foreach ($config in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE")) {
        $isIPv4 = { $_ -match "^\d+\.\d+\.\d+\.\d+$" }
        $addresses = @($config.IPAddress | Where-Object $isIPv4)
        if ($addresses.Count -eq 0) { continue }

        $index = [int]$config.InterfaceIndex
        [PSCustomObject]@{
            Interface = if ($names.ContainsKey($index)) { $names[$index] } else { $config.Description }
            IPv4      = $addresses -join ", "
            Subnet    = @($config.IPSubnet | Where-Object $isIPv4) -join ", "
            Gateway   = @($config.DefaultIPGateway | Where-Object $isIPv4) -join ", "
            DNS       = @($config.DNSServerSearchOrder | Where-Object { $_ }) -join ", "
        }
    }
}

# Names of active antivirus products other than Defender. Empty where Security Center does not exist (Windows Server).
function Get-ActiveThirdPartyAntivirus {
    try { $products = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop) }
    catch { return }

    foreach ($product in $products) {
        $isDefender = $product.displayName -match "Defender" -or $product.pathToSignedProductExe -like "windowsdefender:*"
        $isActive = ([int]$product.productState -band 0xF000) -eq 0x1000
        if ($isActive -and -not $isDefender) { $product.displayName }
    }
}

# Finds the group by SID, because its name follows the Windows language ("Administratorer" in Norwegian).
function Get-LocalAdministratorMembers {
    $sid = "S-1-5-32-544"

    try {
        return @(Get-LocalGroupMember -SID $sid -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource)
    }
    catch { $originalError = $_ }

    # Get-LocalGroupMember fails for the whole group when one member cannot be looked up, such as a deleted account.
    try {
        $account = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value
        $group = [ADSI]"WinNT://./$($account.Split('\')[-1]),group"
        return @(@($group.psbase.Invoke("Members")) | ForEach-Object {
            [PSCustomObject]@{
                Name            = ([string]$_.GetType().InvokeMember("ADsPath", "GetProperty", $null, $_, $null)) -replace "^WinNT://", ""
                ObjectClass     = [string]$_.GetType().InvokeMember("Class", "GetProperty", $null, $_, $null)
                PrincipalSource = "Unknown"
            }
        })
    }
    catch { throw $originalError }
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
            Add-Check $checks (New-Check -Category "System" -Name "Uptime" -Status "WARNING" -Details "$uptimeHours hours since last boot." -Recommendation "Choose Restart, not Shut down. With fast startup, shutting down does not reset Windows completely.")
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
        $evidence = @(Get-PendingRebootEvidence)
        $onlyFileRenames = $evidence.Count -eq 1 -and $evidence[0] -like "*PendingFileRenameOperations"

        if ($onlyFileRenames) {
            Add-Check $checks (New-Check -Category "System" -Name "Pending reboot" -Status "INFO" -Details "Files are waiting to be replaced at the next restart. Many programs leave this behind after an update." -Recommendation "Restart if an installation or update is failing.")
            [PSCustomObject]@{ PendingReboot = $false; Evidence = $evidence[0] }
        }
        elseif ($evidence.Count -gt 0) {
            Add-Check $checks (New-Check -Category "System" -Name "Pending reboot" -Status "WARNING" -Details "Windows is waiting for a restart." -Recommendation "Restart the PC before you troubleshoot further.")
            [PSCustomObject]@{ PendingReboot = $true; Evidence = ($evidence -join "; ") }
        }
        else {
            Add-Check $checks (New-Check -Category "System" -Name "Pending reboot" -Status "OK" -Details "Windows is not waiting for a restart.")
            [PSCustomObject]@{ PendingReboot = $false; Evidence = "None" }
        }
    }

    $sections["Graphics"] = Invoke-SafeSection -Name "Graphics" -Checks $checks -Script {
        Get-CimInstance Win32_VideoController | ForEach-Object {
            # AdapterRAM is a 32-bit value, so it stops just below 4 GB on larger cards.
            $memory = if (-not $_.AdapterRAM) { "Unknown" }
                      elseif ($_.AdapterRAM -ge (4GB - 1MB)) { "4 or more (Windows does not report the exact size here)" }
                      else { [math]::Round($_.AdapterRAM / 1GB, 2) }

            [PSCustomObject]@{
                Name          = $_.Name
                DriverVersion = $_.DriverVersion
                AdapterRAMGB  = $memory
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
                    Add-Check $checks (New-Check -Category "Disk" -Name "Disk space ($($_.DeviceID))" -Status "CRITICAL" -Details "$freePercent% free on $($_.DeviceID)." -Recommendation "Free disk space immediately. Low disk space can break updates, profiles, apps and logging.")
                }
                elseif ($freePercent -lt $Script:ScannerConfig.DiskWarningPercent) {
                    Add-Check $checks (New-Check -Category "Disk" -Name "Disk space ($($_.DeviceID))" -Status "WARNING" -Details "$freePercent% free on $($_.DeviceID)." -Recommendation "Clean up disk space soon.")
                }
                else {
                    Add-Check $checks (New-Check -Category "Disk" -Name "Disk space ($($_.DeviceID))" -Status "OK" -Details "$freePercent% free on $($_.DeviceID).")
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
        $configs = @(Get-IPv4Configuration)

        if ($configs.Count -eq 0) {
            Add-Check $checks (New-Check -Category "Network" -Name "IPv4 configuration" -Status "WARNING" -Details "No active IPv4 configuration found." -Recommendation "Check adapter, DHCP and network connection.")
        }
        else {
            Add-Check $checks (New-Check -Category "Network" -Name "IPv4 configuration" -Status "OK" -Details "$($configs.Count) active IPv4 adapter(s) found.")
        }

        # Virtual and host-only adapters normally have no gateway, so one working gateway is enough.
        $withGateway = @($configs | Where-Object { $_.Gateway })
        if ($configs.Count -gt 0) {
            if ($withGateway.Count -gt 0) {
                Add-Check $checks (New-Check -Category "Network" -Name "Default gateway" -Status "OK" -Details "Default gateway found on $($withGateway.Count) adapter(s).")
            }
            else {
                Add-Check $checks (New-Check -Category "Network" -Name "Default gateway" -Status "WARNING" -Details "No adapter has an IPv4 default gateway." -Recommendation "Verify DHCP/static IP configuration.")
            }
        }

        $configs | ForEach-Object {
            if ($_.IPv4 -match "(^|, )169\.254\.") {
                # An unused or directly connected port is normal as long as another adapter has a gateway.
                $status = if ($withGateway.Count -gt 0) { "INFO" } else { "WARNING" }
                Add-Check $checks (New-Check -Category "Network" -Name "DHCP address $($_.Interface)" -Status $status -Details "$($_.Interface) gave itself a 169.254 address, which means that no DHCP server answered." -Recommendation $(if ($status -eq "WARNING") { "Check the cable or Wi-Fi, the DHCP server and VLAN, then renew the lease." } else { "Ignore this if the port is unused. Another adapter has a working gateway." }))
            }

            if ($_.Gateway -and -not $_.DNS) {
                Add-Check $checks (New-Check -Category "Network" -Name "DNS $($_.Interface)" -Status "WARNING" -Details "No DNS server found on $($_.Interface)." -Recommendation "Verify DNS configuration.")
            }

            $_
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

        # Defender turns itself off when another antivirus takes over. That is normal, not a fault.
        $otherAntivirus = @(Get-ActiveThirdPartyAntivirus)

        try { $mp = Get-MpComputerStatus }
        catch {
            if ($otherAntivirus.Count -eq 0) { throw }
            Add-Check $checks (New-Check -Category "Security" -Name "Defender realtime protection" -Status "INFO" -Details "Defender is not running. Active antivirus: $($otherAntivirus -join ', ').")
            return "Defender is not running. Another antivirus is active."
        }

        if ($mp.RealTimeProtectionEnabled) {
            Add-Check $checks (New-Check -Category "Security" -Name "Defender realtime protection" -Status "OK" -Details "Real-time protection is enabled.")
        }
        elseif ($otherAntivirus.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Security" -Name "Defender realtime protection" -Status "INFO" -Details "Defender real-time protection is off. Active antivirus: $($otherAntivirus -join ', ').")
        }
        else {
            Add-Check $checks (New-Check -Category "Security" -Name "Defender realtime protection" -Status "CRITICAL" -Details "Real-time protection is disabled and no other active antivirus was found." -Recommendation "Enable Defender or verify active third-party EDR/AV.")
        }

        if ($mp.AntivirusSignatureLastUpdated -and ($mp.RealTimeProtectionEnabled -or $otherAntivirus.Count -eq 0)) {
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
            QuickScanAge              = if ($mp.QuickScanAge -eq [uint32]::MaxValue) { "Never" } else { $mp.QuickScanAge }
            FullScanAge               = if ($mp.FullScanAge -eq [uint32]::MaxValue) { "Never" } else { $mp.FullScanAge }
        }
    }

    $sections["Security Center Antivirus"] = Invoke-SafeSection -Name "Security Center Antivirus" -Checks $checks -Script {
        if ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) {
            return "Windows Server has no Security Center."
        }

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

        # ActiveStore is what applies right now, Group Policy included.
        $profiles = try { @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) } catch { @(Get-NetFirewallProfile) }

        $profiles | Sort-Object Name | ForEach-Object {
            if ([string]$_.Enabled -eq "True") {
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

        # Code 22 means that someone disabled the device.
        $faultyDevices = @($problemDevices | Where-Object { $_.ConfigManagerErrorCode -ne 22 })

        if ($problemDevices.Count -gt 0 -and $faultyDevices.Count -eq 0) {
            Add-Check $checks (New-Check -Category "Devices" -Name "Driver/device problems" -Status "INFO" -Details "$($problemDevices.Count) device(s) are turned off in Device Manager. No other device errors found.")
            $problemDevices | Select-Object Name, PNPClass, Status, ConfigManagerErrorCode, DeviceID
        }
        elseif ($problemDevices.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Devices" -Name "Driver/device problems" -Status "WARNING" -Details "$($faultyDevices.Count) device(s) have an error in Device Manager." -Recommendation "Open Device Manager and look for devices with a warning sign. The error codes are under Device Manager Problems.")
            $problemDevices | Select-Object Name, PNPClass, Status, ConfigManagerErrorCode, DeviceID
        }
        else {
            Add-Check $checks (New-Check -Category "Devices" -Name "Driver/device problems" -Status "OK" -Details "No device errors in Device Manager.")
            "No device errors in Device Manager."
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

        $members = @(Get-LocalAdministratorMembers)

        if ($members.Count -gt 5) {
            Add-Check $checks (New-Check -Category "Security" -Name "Local administrators" -Status "WARNING" -Details "$($members.Count) local administrator member(s) found." -Recommendation "Review local administrator membership.")
        }
        else {
            Add-Check $checks (New-Check -Category "Security" -Name "Local administrators" -Status "INFO" -Details "$($members.Count) member(s) in the local administrators group.")
        }

        $members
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
        $events = @(Get-EventErrors -LogName "System")
        $significant = @($events | Where-Object { Get-SignificantEventLabel $_ })
        $days = $Script:ScannerConfig.EventLookbackDays

        if ($significant.Count -gt 0) {
            # Windows logs one unexpected shutdown under two sources, so count the source with the most events.
            $faults = @($significant | Group-Object { Get-SignificantEventLabel $_ } | ForEach-Object {
                $most = ($_.Group | Group-Object ProviderName | Measure-Object -Property Count -Maximum).Maximum
                $ids = @($_.Group | ForEach-Object { $_.Id } | Sort-Object -Unique) -join ", "
                "$most x $($_.Name) (event $ids)"
            }) -join "; "
            Add-Check $checks (New-Check -Category "Events" -Name "System event errors" -Status "WARNING" -Details "In the last $days day(s): $faults." -Recommendation "Take a backup first. Then compare the times under Recent System Events with what the user was doing.")
        }
        elseif ($events.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Events" -Name "System event errors" -Status "INFO" -Details "$($events.Count) error(s) in the System log in the last $days day(s), none of them known signs of a crash, disk or hardware fault." -Recommendation "Compare the times with when the problem occurred.")
        }
        else {
            Add-Check $checks (New-Check -Category "Events" -Name "System event errors" -Status "OK" -Details "No critical/error system events found in lookback window.")
        }

        $ordinary = @($events | Where-Object { -not (Get-SignificantEventLabel $_) })
        @($significant) + @($ordinary) |
            Select-Object -First $Script:ScannerConfig.MaxEvents |
            Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message
    }

    $sections["Recent Application Events"] = Invoke-SafeSection -Name "Recent Application Events" -Checks $checks -Script {
        $events = @(Get-EventErrors -LogName "Application")

        if ($events.Count -gt 0) {
            Add-Check $checks (New-Check -Category "Events" -Name "Application event errors" -Status "INFO" -Details "$($events.Count) critical/error application event(s) found in the last $($Script:ScannerConfig.EventLookbackDays) day(s).")
        }
        else {
            Add-Check $checks (New-Check -Category "Events" -Name "Application event errors" -Status "OK" -Details "No critical/error application events found in lookback window.")
        }

        $events | Select-Object -First $Script:ScannerConfig.MaxEvents | Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message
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

    ConvertTo-PlainData -Value ([PSCustomObject]@{
        Meta        = [PSCustomObject]$meta
        Overall     = $overall
        HealthScore = $score
        CoveragePercent = $coverage
        Counts      = [PSCustomObject]$counts
        Checks      = $checksArray | Sort-Object @{ Expression = { Get-StatusRank $_.Status }; Descending = $true }, Category, Name
        Sections    = $sections
    })
}

# Prepares a scan in its own runspace, with this script's functions and settings. The caller starts it.
function New-BackgroundScan {
    $state = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($function in (Get-ChildItem -Path Function:)) {
        $state.Commands.Add([System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($function.Name, $function.Definition))
    }
    $state.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::new("ScannerConfig", $Script:ScannerConfig, ""))

    $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($state)
    $runspace.Open()

    $shell = [System.Management.Automation.PowerShell]::Create()
    $shell.Runspace = $runspace
    [void]$shell.AddScript('Set-StrictMode -Version Latest; $ErrorActionPreference = "Stop"; Get-SystemScannerReport')
    return $shell
}

# ============================================================
# TEXTS SHARED BY THE WINDOW, THE CLIPBOARD AND THE HTML REPORT
# ============================================================

function Get-VerdictText {
    param([Parameter(Mandatory)][object]$Report)

    $critical = $Report.Counts.CRITICAL
    $warnings = $Report.Counts.WARNING
    $parts = @()
    if ($critical -gt 0) { $parts += "$critical critical $(if ($critical -eq 1) { 'problem' } else { 'problems' })" }
    if ($warnings -gt 0) { $parts += "$warnings $(if ($warnings -eq 1) { 'warning' } else { 'warnings' })" }

    if ($parts.Count -gt 0) { return $parts -join " and " }
    if ($null -eq $Report.HealthScore) { return "Too few checks returned data" }
    return "No problems found"
}

function Get-FactsText {
    param([Parameter(Mandatory)][object]$Report)

    $computer = @($Report.Meta.ComputerName)
    $system = @(Get-ReportSection -Report $Report -Name "System")[0]
    if ($null -ne $system -and $system.PSObject.Properties.Name -contains "OS") { $computer += $system.OS -replace "^Microsoft ", "" }

    $dot = "  $([char]0x00B7)  "
    [PSCustomObject]@{
        Computer = $computer -join $dot
        Scan     = "$($Report.Counts.TOTAL - $Report.Counts.UNKNOWN) of $($Report.Counts.TOTAL) checks returned data$($dot)Scanned $($Report.Meta.GeneratedAt)"
        Score    = "Health score $(Format-HealthScore $Report.HealthScore)"
    }
}

function Get-FindingViews {
    param([Parameter(Mandatory)][object]$Report)

    $levels = @{ CRITICAL = "Critical"; WARNING = "Warning"; UNKNOWN = "No data"; INFO = "Note"; OK = "Passed" }
    foreach ($check in $Report.Checks) {
        [PSCustomObject]@{
            Level   = $levels[$check.Status]
            Title   = $check.Name
            Details = $check.Details
            Action  = [string]$check.Recommendation
        }
    }
}

# One group of name/value rows for each item in a section.
function Get-SectionView {
    param(
        [Parameter(Mandatory)][object]$Report,
        [Parameter(Mandatory)][string]$Name
    )

    foreach ($item in @(Get-ReportSection -Report $Report -Name $Name)) {
        $rows = if ($null -eq $item) { [PSCustomObject]@{ Name = "No data"; Value = "" } }
                elseif ($item -is [string]) { [PSCustomObject]@{ Name = "Result"; Value = $item } }
                else { $item.PSObject.Properties | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Value = (ConvertTo-SafeText -Value $_.Value) } } }
        [PSCustomObject]@{ Rows = @($rows) }
    }
}

function Get-SummaryText {
    param(
        [Parameter(Mandatory)][object]$Report,
        [switch]$Anonymized
    )

    if ($Anonymized) { $Report = Get-PrivacySafeReport -Report $Report }

    $facts = Get-FactsText -Report $Report
    $lines = @("IT Support System Scanner", (Get-VerdictText -Report $Report), $facts.Score, $facts.Computer, $facts.Scan, "")
    foreach ($check in @($Report.Checks | Where-Object { $_.Status -in @("CRITICAL", "WARNING", "UNKNOWN") })) {
        $lines += "$(Get-StatusPrefix $check.Status) $($check.Name): $($check.Details)"
    }
    return $lines -join "`r`n"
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
    [void]$lines.Add("Health score     : $(Format-HealthScore $Report.HealthScore) (known checks)")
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

    return $text
}

function Convert-ReportToHtml {
    param(
        [Parameter(Mandatory)]
        [object]$Report,

        [switch]$Anonymized
    )

    if ($Anonymized) {
        $Report = Get-PrivacySafeReport -Report $Report
    }

    $levels = @{ CRITICAL = "Critical"; WARNING = "Warning"; UNKNOWN = "No data"; INFO = "Note"; OK = "Passed" }
    $findingsRows = foreach ($check in $Report.Checks) {
        $name = [System.Net.WebUtility]::HtmlEncode($check.Name)
        $details = [System.Net.WebUtility]::HtmlEncode($check.Details)
        $action = if ($check.Recommendation) { "<div class='action'>$([System.Net.WebUtility]::HtmlEncode($check.Recommendation))</div>" } else { "" }
        "<tr><td class='s-$($check.Status.ToLowerInvariant())'>$($levels[$check.Status])</td><td><strong>$name</strong>$details$action</td></tr>"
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

    $verdict = [System.Net.WebUtility]::HtmlEncode((Get-VerdictText -Report $Report))
    $facts = Get-FactsText -Report $Report
    $facts = @($facts.Computer, "$($facts.Score). $($facts.Scan)" | ForEach-Object { [System.Net.WebUtility]::HtmlEncode($_) }) -join "<br>"
    $privacy = if ($Anonymized) { "Safe-share report: names and addresses are hidden. Read it before you share it." } else { "Full report: may contain names, addresses and serial numbers." }

    $html = @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IT Support System Scanner Report</title>
<style>
:root { --bg: #f6f7f8; --panel: #ffffff; --ink: #18222c; --muted: #55616d; --line: #dce1e6; --critical: #b3261e; --warning: #8a5000; --ok: #1d6b3e; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.5 "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif; }
header, main { max-width: 1040px; margin: 0 auto; padding: 0 28px; }
.top { background: var(--panel); border-bottom: 1px solid var(--line); }
header { padding-block: 32px 28px; }
h1 { margin: 0; font-size: 28px; line-height: 1.2; font-weight: 600; }
header p { margin: 8px 0 0; color: var(--muted); overflow-wrap: anywhere; }
header p.privacy { color: var(--ink); }
h2 { margin: 36px 0 8px; font-size: 18px; font-weight: 600; }
table { width: 100%; border-collapse: collapse; }
td, th { padding: 10px 16px 10px 0; border-top: 1px solid var(--line); vertical-align: top; text-align: left; overflow-wrap: anywhere; }
.findings td:first-child { width: 104px; font-weight: 600; color: var(--muted); }
.findings strong { display: block; font-weight: 600; }
.findings .action { color: var(--muted); }
.s-ok { color: var(--ok) !important; }
.s-warning { color: var(--warning) !important; }
.s-critical { color: var(--critical) !important; }
.kv th { width: 230px; font-weight: 400; color: var(--muted); }
.kv td, .kv th { border-top: 0; padding-block: 3px; }
.kv .spacer td { height: 13px; padding: 0; border-bottom: 1px solid var(--line); }
.kv .spacer + tr > * { padding-top: 13px; }
.kv .spacer:last-child { display: none; }
pre { white-space: pre-wrap; margin: 0; font: inherit; }
footer { max-width: 1040px; margin: 40px auto 0; padding: 20px 28px 40px; color: var(--muted); }
@media (max-width: 600px) { .kv th { width: 42%; } .findings td:first-child { width: 82px; } }
@media print { body { background: #fff; } section, tr { break-inside: avoid; } }
</style>
</head>
<body>
<div class="top"><header>
<h1>$verdict</h1>
<p>$facts</p>
<p class="privacy">$privacy</p>
</header></div>
<main>
<section><h2>Findings</h2><table class="findings">$($findingsRows -join "`n")</table></section>
$($sectionBlocks -join "`n")
</main>
<footer>IT Support System Scanner $($Report.Meta.Version) by Hammad Mir</footer>
</body>
</html>
"@

    return $html
}

function Write-ReportFile {
    param(
        [Parameter(Mandatory)]
        [object]$Report,

        [Parameter(Mandatory)]
        [string]$Format,

        [Parameter(Mandatory)]
        [string]$Path,

        [switch]$Anonymized
    )

    $content = switch ($Format) {
        "TXT"  { Convert-ReportToText -Report $Report -Anonymized:$Anonymized }
        "HTML" { Convert-ReportToHtml -Report $Report -Anonymized:$Anonymized }
        "JSON" {
            $data = if ($Anonymized) { Get-PrivacySafeReport -Report $Report } else { $Report }
            $data | ConvertTo-Json -Depth 12
        }
    }

    $content | Out-File -FilePath $Path -Encoding UTF8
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

        Write-ReportFile -Report $Report -Format $format -Path $path -Anonymized:$Anonymized
        [void]$written.Add($path)
    }

    return $written
}

# ============================================================
# WINDOW
# ============================================================

function Get-WindowXaml {
@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IT Support System Scanner - Hammad Mir" Width="1040" Height="760" MinWidth="780" MinHeight="480"
        WindowStartupLocation="CenterScreen" Background="#F6F7F8" UseLayoutRounding="True"
        FontFamily="Segoe UI Variable Text, Segoe UI" FontSize="14" Foreground="#18222C">
  <Window.Resources>
    <SolidColorBrush x:Key="Ink" Color="#18222C"/>
    <SolidColorBrush x:Key="Muted" Color="#55616D"/>
    <SolidColorBrush x:Key="Line" Color="#DCE1E6"/>
    <SolidColorBrush x:Key="Accent" Color="#1F4E79"/>

    <!-- 16 x 16 icons with the symbol cut out of the shape -->
    <Geometry x:Key="IconCritical">M8,1 A7,7 0 1 1 7.99,1 Z M7.1,4 H8.9 V9 H7.1 Z M7.1,10.4 H8.9 V12.1 H7.1 Z</Geometry>
    <Geometry x:Key="IconWarning">M8,1.2 L15.4,14.6 L0.6,14.6 Z M7.1,6 H8.9 V10.4 H7.1 Z M7.1,11.5 H8.9 V13.1 H7.1 Z</Geometry>
    <Geometry x:Key="IconNoData">M8,1 A7,7 0 1 1 7.99,1 Z M4.5,7.1 H11.5 V8.9 H4.5 Z</Geometry>
    <Geometry x:Key="IconNote">M8,1 A7,7 0 1 1 7.99,1 Z M7.1,3.9 H8.9 V5.6 H7.1 Z M7.1,7 H8.9 V12 H7.1 Z</Geometry>
    <Geometry x:Key="IconPassed">M8,1 A7,7 0 1 1 7.99,1 Z M3.9,8.2 L5.1,7 L7,8.9 L11,4.9 L12.2,6.1 L7,11.3 Z</Geometry>

    <Style x:Key="PlainButton" TargetType="Button">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="{StaticResource Ink}"/>
      <Setter Property="BorderBrush" Value="#B9C2CB"/>
      <Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="8,0,0,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Face" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}" RenderTransformOrigin="0.5,0.5">
              <Border.RenderTransform><ScaleTransform/></Border.RenderTransform>
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <EventTrigger RoutedEvent="PreviewMouseLeftButtonDown"><BeginStoryboard><Storyboard>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleX" To="0.97" Duration="0:0:0.08"/>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleY" To="0.97" Duration="0:0:0.08"/>
              </Storyboard></BeginStoryboard></EventTrigger>
              <EventTrigger RoutedEvent="PreviewMouseLeftButtonUp"><BeginStoryboard><Storyboard>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleX" To="1" Duration="0:0:0.14"/>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleY" To="1" Duration="0:0:0.14"/>
              </Storyboard></BeginStoryboard></EventTrigger>
              <EventTrigger RoutedEvent="MouseLeave"><BeginStoryboard><Storyboard>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleX" To="1" Duration="0:0:0.14"/>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleY" To="1" Duration="0:0:0.14"/>
              </Storyboard></BeginStoryboard></EventTrigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Face" Property="Background" Value="#EDF1F5"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Face" Property="Background" Value="#E0E6EC"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Face" Property="BorderBrush" Value="#1F4E79"/><Setter TargetName="Face" Property="BorderThickness" Value="2"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Face" Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="MainButton" TargetType="Button">
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="Padding" Value="16,7"/>
      <Setter Property="Margin" Value="8,0,0,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Face" Background="{StaticResource Accent}" BorderBrush="#1F4E79" BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}" RenderTransformOrigin="0.5,0.5">
              <Border.RenderTransform><ScaleTransform/></Border.RenderTransform>
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <EventTrigger RoutedEvent="PreviewMouseLeftButtonDown"><BeginStoryboard><Storyboard>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleX" To="0.97" Duration="0:0:0.08"/>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleY" To="0.97" Duration="0:0:0.08"/>
              </Storyboard></BeginStoryboard></EventTrigger>
              <EventTrigger RoutedEvent="PreviewMouseLeftButtonUp"><BeginStoryboard><Storyboard>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleX" To="1" Duration="0:0:0.14"/>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleY" To="1" Duration="0:0:0.14"/>
              </Storyboard></BeginStoryboard></EventTrigger>
              <EventTrigger RoutedEvent="MouseLeave"><BeginStoryboard><Storyboard>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleX" To="1" Duration="0:0:0.14"/>
                <DoubleAnimation Storyboard.TargetName="Face" Storyboard.TargetProperty="RenderTransform.ScaleY" To="1" Duration="0:0:0.14"/>
              </Storyboard></BeginStoryboard></EventTrigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Face" Property="Background" Value="#2A6296"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Face" Property="Background" Value="#173B5C"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Face" Property="BorderBrush" Value="#18222C"/><Setter TargetName="Face" Property="BorderThickness" Value="2"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Face" Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="TabItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="Tab" Background="Transparent" BorderBrush="Transparent" BorderThickness="0,0,0,2" Padding="2,10" Margin="0,0,24,0">
              <ContentPresenter x:Name="Label" ContentSource="Header" TextElement.Foreground="{StaticResource Muted}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Label" Property="TextElement.Foreground" Value="{StaticResource Ink}"/></Trigger>
              <Trigger Property="IsSelected" Value="True"><Setter TargetName="Tab" Property="BorderBrush" Value="{StaticResource Accent}"/><Setter TargetName="Label" Property="TextElement.Foreground" Value="{StaticResource Ink}"/><Setter TargetName="Label" Property="TextElement.FontWeight" Value="SemiBold"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Tab" Property="Background" Value="#E4EBF2"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="ListBoxItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Border x:Name="Row" Background="Transparent" BorderBrush="Transparent" BorderThickness="1" CornerRadius="6" Padding="10,6" Margin="0,0,0,2">
              <ContentPresenter/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Row" Property="Background" Value="#EAEEF2"/></Trigger>
              <Trigger Property="IsSelected" Value="True"><Setter TargetName="Row" Property="Background" Value="#DDE8F2"/><Setter Property="FontWeight" Value="SemiBold"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Row" Property="BorderBrush" Value="#1F4E79"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="ScrollBar">
      <Style.Triggers>
        <Trigger Property="Orientation" Value="Vertical">
          <Setter Property="Width" Value="12"/>
          <Setter Property="Template">
            <Setter.Value>
              <ControlTemplate TargetType="ScrollBar">
                <Track x:Name="PART_Track" IsDirectionReversed="True">
                  <Track.DecreaseRepeatButton><RepeatButton Command="ScrollBar.PageUpCommand" Opacity="0" Focusable="False"/></Track.DecreaseRepeatButton>
                  <Track.IncreaseRepeatButton><RepeatButton Command="ScrollBar.PageDownCommand" Opacity="0" Focusable="False"/></Track.IncreaseRepeatButton>
                  <Track.Thumb>
                    <Thumb>
                      <Thumb.Template>
                        <ControlTemplate TargetType="Thumb">
                          <Border Background="Transparent"><Border x:Name="Bar" Background="#B4BEC8" CornerRadius="3" Margin="3,2"/></Border>
                          <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bar" Property="Background" Value="#8593A1"/></Trigger></ControlTemplate.Triggers>
                        </ControlTemplate>
                      </Thumb.Template>
                    </Thumb>
                  </Track.Thumb>
                </Track>
              </ControlTemplate>
            </Setter.Value>
          </Setter>
        </Trigger>
      </Style.Triggers>
    </Style>

    <Style TargetType="CheckBox">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <StackPanel Orientation="Horizontal" Background="Transparent">
              <Border x:Name="Box" Width="18" Height="18" CornerRadius="4" BorderThickness="1" BorderBrush="#7C8A97" Background="White" Margin="0,1,8,0" VerticalAlignment="Center">
                <Path x:Name="Tick" Data="M3.5,8.2 L6.8,11.4 L12.6,4.8" Stroke="White" StrokeThickness="2" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0"/>
              </Border>
              <ContentPresenter VerticalAlignment="Center"/>
            </StackPanel>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="Box" Property="Background" Value="{StaticResource Accent}"/>
                <Setter TargetName="Box" Property="BorderBrush" Value="{StaticResource Accent}"/>
                <Trigger.EnterActions><BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="Tick" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.12"/></Storyboard></BeginStoryboard></Trigger.EnterActions>
                <Trigger.ExitActions><BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="Tick" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.08"/></Storyboard></BeginStoryboard></Trigger.ExitActions>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="#18222C"/><Setter TargetName="Box" Property="BorderThickness" Value="2"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <DataTemplate x:Key="FindingRow">
      <Border x:Name="Row" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="20,14">
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="116"/><ColumnDefinition/></Grid.ColumnDefinitions>
          <StackPanel Orientation="Horizontal" VerticalAlignment="Top">
            <Path x:Name="Icon" Data="{StaticResource IconNote}" Fill="{Binding Foreground, ElementName=Level}" Width="16" Height="16" Margin="0,2,8,0" VerticalAlignment="Top"/>
            <TextBlock x:Name="Level" Text="{Binding Level}" FontWeight="SemiBold" Foreground="{StaticResource Muted}"/>
          </StackPanel>
          <StackPanel Grid.Column="1" MaxWidth="760" HorizontalAlignment="Left">
            <TextBlock Text="{Binding Title}" FontWeight="SemiBold" TextWrapping="Wrap"/>
            <TextBlock Text="{Binding Details}" TextWrapping="Wrap" Margin="0,3,0,0"/>
            <TextBlock x:Name="Action" Text="{Binding Action}" TextWrapping="Wrap" Foreground="{StaticResource Muted}" Margin="0,3,0,0"/>
          </StackPanel>
        </Grid>
      </Border>
      <DataTemplate.Triggers>
        <DataTrigger Binding="{Binding Level}" Value="Critical"><Setter TargetName="Level" Property="Foreground" Value="#B3261E"/><Setter TargetName="Icon" Property="Data" Value="{StaticResource IconCritical}"/></DataTrigger>
        <DataTrigger Binding="{Binding Level}" Value="Warning"><Setter TargetName="Level" Property="Foreground" Value="#8A5000"/><Setter TargetName="Icon" Property="Data" Value="{StaticResource IconWarning}"/></DataTrigger>
        <DataTrigger Binding="{Binding Level}" Value="Passed"><Setter TargetName="Level" Property="Foreground" Value="#1D6B3E"/><Setter TargetName="Icon" Property="Data" Value="{StaticResource IconPassed}"/></DataTrigger>
        <DataTrigger Binding="{Binding Level}" Value="No data"><Setter TargetName="Icon" Property="Data" Value="{StaticResource IconNoData}"/></DataTrigger>
        <DataTrigger Binding="{Binding RelativeSource={RelativeSource PreviousData}}" Value="{x:Null}"><Setter TargetName="Row" Property="BorderThickness" Value="0"/></DataTrigger>
        <DataTrigger Binding="{Binding Action}" Value=""><Setter TargetName="Action" Property="Visibility" Value="Collapsed"/></DataTrigger>
      </DataTemplate.Triggers>
    </DataTemplate>

    <DataTemplate x:Key="DetailRow">
      <Grid Margin="0,0,0,7">
        <Grid.ColumnDefinitions><ColumnDefinition Width="210"/><ColumnDefinition/></Grid.ColumnDefinitions>
        <TextBlock Text="{Binding Name}" Foreground="{StaticResource Muted}" TextWrapping="Wrap" Margin="0,0,12,0"/>
        <TextBox Grid.Column="1" Text="{Binding Value, Mode=OneWay}" IsReadOnly="True" TextWrapping="Wrap" BorderThickness="0" Background="Transparent" Foreground="{StaticResource Ink}" Padding="0" Margin="-2,0,0,0"/>
      </Grid>
    </DataTemplate>
    <DataTemplate x:Key="DetailGroup">
      <Border BorderBrush="{StaticResource Line}" BorderThickness="0,0,0,1" Padding="0,14,0,7">
        <ItemsControl ItemsSource="{Binding Rows}" ItemTemplate="{StaticResource DetailRow}" Focusable="False"/>
      </Border>
    </DataTemplate>
  </Window.Resources>

  <DockPanel x:Name="Root" Background="#F6F7F8">
    <Border DockPanel.Dock="Top" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="0,0,0,1" Padding="28,22,28,22">
      <DockPanel>
        <StackPanel DockPanel.Dock="Right" Margin="24,0,0,0" VerticalAlignment="Top">
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
            <Button x:Name="ScanButton" Content="Scan again" Style="{StaticResource PlainButton}"/>
            <Button x:Name="CopyButton" Content="Copy summary" Style="{StaticResource PlainButton}"/>
            <Button x:Name="SaveButton" Content="Save report..." Style="{StaticResource MainButton}"/>
          </StackPanel>
          <CheckBox x:Name="SafeCheck" Content="Hide names and addresses when saving or copying" IsChecked="True" Foreground="{StaticResource Muted}" HorizontalAlignment="Right" Margin="0,12,0,0"/>
        </StackPanel>
        <Grid x:Name="Ring" DockPanel.Dock="Left" Width="84" Height="84" Margin="0,0,22,0" VerticalAlignment="Top">
          <Ellipse Stroke="#E3E8ED" StrokeThickness="7"/>
          <Ellipse x:Name="RingValue" Stroke="{StaticResource Accent}" StrokeThickness="7" StrokeDashArray="34.56 34.56" StrokeDashOffset="34.56" RenderTransformOrigin="0.5,0.5">
            <Ellipse.RenderTransform><RotateTransform Angle="-90"/></Ellipse.RenderTransform>
          </Ellipse>
          <StackPanel VerticalAlignment="Center">
            <TextBlock x:Name="RingNumber" FontFamily="Segoe UI Variable Display, Segoe UI" FontSize="24" FontWeight="SemiBold" HorizontalAlignment="Center" LineHeight="26" LineStackingStrategy="BlockLineHeight"/>
            <TextBlock x:Name="RingLabel" FontSize="11" Foreground="{StaticResource Muted}" HorizontalAlignment="Center"/>
          </StackPanel>
        </Grid>
        <StackPanel VerticalAlignment="Center">
          <TextBlock x:Name="Verdict" Text="Scanning this PC" FontFamily="Segoe UI Variable Display, Segoe UI" FontSize="26" FontWeight="SemiBold" TextWrapping="Wrap"/>
          <TextBlock x:Name="Facts" Foreground="{StaticResource Muted}" TextWrapping="Wrap" Margin="0,6,0,0"/>
        </StackPanel>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="28,9">
      <TextBlock x:Name="Notice" Text="Reads system information. Changes nothing on this PC." Foreground="{StaticResource Muted}" TextTrimming="CharacterEllipsis" AutomationProperties.LiveSetting="Polite"/>
    </Border>

    <TabControl x:Name="Tabs" Background="Transparent" BorderThickness="0" Padding="0" Margin="28,6,0,0">
      <TabItem Header="Findings">
        <ScrollViewer VerticalScrollBarVisibility="Auto" Focusable="False">
          <StackPanel Margin="0,4,28,20">
            <WrapPanel x:Name="Steps" Margin="0,14,0,0"/>
            <Border x:Name="FindingsPanel" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="8" Margin="0,12,0,0" Visibility="Collapsed">
              <ItemsControl x:Name="Findings" ItemTemplate="{StaticResource FindingRow}" Focusable="False"/>
            </Border>
            <Button x:Name="PassedButton" Style="{StaticResource PlainButton}" Margin="0,18,0,4" HorizontalAlignment="Left" Visibility="Collapsed"/>
            <Border x:Name="PassedPanel" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="8" Margin="0,10,0,0" Visibility="Collapsed">
              <ItemsControl x:Name="Passed" ItemTemplate="{StaticResource FindingRow}" Focusable="False"/>
            </Border>
          </StackPanel>
        </ScrollViewer>
      </TabItem>
      <TabItem Header="System details">
        <DockPanel Margin="0,14,0,0">
          <ListBox x:Name="SectionList" DockPanel.Dock="Left" Width="216" Background="Transparent" BorderThickness="0" Margin="0,0,20,16" ScrollViewer.HorizontalScrollBarVisibility="Disabled"/>
          <ScrollViewer x:Name="DetailScroll" VerticalScrollBarVisibility="Auto" Focusable="False">
            <ItemsControl x:Name="Details" ItemTemplate="{StaticResource DetailGroup}" Focusable="False" Margin="0,0,28,28"/>
          </ScrollViewer>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@
}

# ---- Motion. Every movement explains something: progress, the result, or what a click did. ----

# Follows "Animation effects" in the Windows settings.
function Test-MotionAllowed { [System.Windows.SystemParameters]::ClientAreaAnimation }

function Start-Animation {
    param($Target, $Property, [double]$To, [int]$Milliseconds = 220, [int]$Delay = 0)

    $duration = if (Test-MotionAllowed) { $Milliseconds } else { 0 }
    $animation = New-Object System.Windows.Media.Animation.DoubleAnimation($To, [System.Windows.Duration][TimeSpan]::FromMilliseconds($duration))
    if ($duration -gt 0) { $animation.BeginTime = [TimeSpan]::FromMilliseconds($Delay) }
    $ease = New-Object System.Windows.Media.Animation.QuinticEase
    $ease.EasingMode = "EaseOut"
    $animation.EasingFunction = $ease
    $Target.BeginAnimation($Property, $animation)
}

# Rows rise into place one after the other. Only the first rows wait, so a long list is not slow.
function Show-RowsInTurn {
    param($List)

    if (-not (Test-MotionAllowed)) { return }
    $List.UpdateLayout()
    for ($i = 0; $i -lt $List.Items.Count; $i++) {
        $row = $List.ItemContainerGenerator.ContainerFromIndex($i)
        if ($null -eq $row) { continue }
        $move = New-Object System.Windows.Media.TranslateTransform(0, 10)
        $row.RenderTransform = $move
        $row.Opacity = 0
        $delay = [math]::Min($i, 8) * 45
        Start-Animation $row ([System.Windows.UIElement]::OpacityProperty) 1 -Milliseconds 260 -Delay $delay
        Start-Animation $move ([System.Windows.Media.TranslateTransform]::YProperty) 0 -Milliseconds 320 -Delay $delay
    }
}

# Fills the ring to a share between 0 and 1.
function Set-Ring {
    param($Ui, [double]$Share, [string]$Color, [int]$Milliseconds = 300)

    $length = 34.56
    $Ui.RingValue.Stroke = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($Color)
    Start-Animation $Ui.RingValue ([System.Windows.Shapes.Shape]::StrokeDashOffsetProperty) ($length * (1 - $Share)) -Milliseconds $Milliseconds
}

# Counts up to the score with the same speed curve as the ring.
function Start-ScoreCount {
    param($TextBlock, [int]$Score, [int]$Milliseconds)

    $property = [System.Windows.Controls.TextBlock]::TextProperty
    $TextBlock.BeginAnimation($property, $null)
    $TextBlock.Text = "$Score"
    if (-not (Test-MotionAllowed)) { return }

    $count = New-Object System.Windows.Media.Animation.StringAnimationUsingKeyFrames
    $steps = 30
    for ($i = 0; $i -le $steps; $i++) {
        $eased = 1 - [math]::Pow(1 - $i / $steps, 5)
        $time = [System.Windows.Media.Animation.KeyTime]::FromTimeSpan([TimeSpan]::FromMilliseconds($Milliseconds * $i / $steps))
        [void]$count.KeyFrames.Add((New-Object System.Windows.Media.Animation.DiscreteStringKeyFrame("$([math]::Round($Score * $eased))", $time)))
    }
    $count.FillBehavior = "Stop"
    $TextBlock.BeginAnimation($property, $count)
}

# The names of the scan's sections, in the order they run.
function Get-ScanStepNames {
    $pattern = 'Invoke-SafeSection -Name "([^"]+)"'
    [regex]::Matches((Get-Command Get-SystemScannerReport).Definition, $pattern) | ForEach-Object { $_.Groups[1].Value }
}

function New-StepView {
    param([string]$Name)

    $text = New-Object System.Windows.Controls.TextBlock
    $text.Text = $Name
    $tick = New-Object System.Windows.Shapes.Path
    $tick.Data = [System.Windows.Media.Geometry]::Parse("M1,6.5 L4.5,10 L11,2.5")
    $tick.Stroke = (New-Object System.Windows.Media.BrushConverter).ConvertFromString("#1D6B3E")
    $tick.StrokeThickness = 2
    $tick.Width = 13
    $tick.Height = 13
    $tick.Margin = "0,4,8,0"
    $tick.VerticalAlignment = "Top"
    $tick.Opacity = 0
    $row = New-Object System.Windows.Controls.StackPanel
    $row.Orientation = "Horizontal"
    $row.Width = 236
    $row.Margin = "0,0,0,14"
    $row.Opacity = 0.45
    [void]$row.Children.Add($tick)
    [void]$row.Children.Add($text)
    return $row
}

function Show-SystemScannerGui {
    $window = [System.Windows.Markup.XamlReader]::Parse((Get-WindowXaml))
    # Fit on small screens, where the default size would end up behind the taskbar.
    $window.Height = [math]::Min($window.Height, [System.Windows.SystemParameters]::WorkArea.Height)
    $window.Width = [math]::Min($window.Width, [System.Windows.SystemParameters]::WorkArea.Width)

    $ui = @{}
    foreach ($name in "ScanButton", "CopyButton", "SaveButton", "SafeCheck", "Verdict", "Facts", "Ring", "RingValue", "RingNumber", "RingLabel", "Notice", "Steps", "FindingsPanel", "Findings", "PassedButton", "PassedPanel", "Passed", "SectionList", "DetailScroll", "Details") {
        $ui[$name] = $window.FindName($name)
    }

    $state = @{ Report = $null; Shell = $null; Handle = $null; PassedCount = 0; StepNames = @(Get-ScanStepNames); StepsDone = 0 }

    # The scan runs in the background so that the window stays responsive. A timer on the window's own
    # thread shows the current step and picks up the report when it is ready.
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(100)

    $setBusy = {
        param([bool]$Busy)
        $ui.ScanButton.IsEnabled = -not $Busy
        $ui.CopyButton.IsEnabled = -not $Busy -and $null -ne $state.Report
        $ui.SaveButton.IsEnabled = -not $Busy -and $null -ne $state.Report
    }

    # Ticks off the sections before the given number, and moves the ring along.
    $showSteps = {
        param([int]$Done)
        $opacity = [System.Windows.UIElement]::OpacityProperty
        for ($i = $state.StepsDone; $i -lt $Done; $i++) {
            $row = $ui.Steps.Children[$i]
            Start-Animation $row $opacity 1 -Milliseconds 160
            Start-Animation $row.Children[0] $opacity 1 -Milliseconds 160
        }
        if ($Done -gt $state.StepsDone) {
            $state.StepsDone = $Done
            $ui.RingNumber.Text = "$Done"
            Set-Ring $ui ($Done / $state.StepNames.Count) "#1F4E79"
        }
    }

    # Shows on the button itself that the click worked.
    $confirm = {
        param($Button, [string]$Text)
        $before = $Button.Content
        $Button.MinWidth = $Button.ActualWidth
        $Button.Content = $Text
        $Button.IsHitTestVisible = $false
        $revert = New-Object System.Windows.Threading.DispatcherTimer
        $revert.Interval = [TimeSpan]::FromMilliseconds(1600)
        $revert.Tag = @{ Button = $Button; Content = $before }
        $revert.Add_Tick({
            param($timerObject)
            $timerObject.Stop()
            $timerObject.Tag.Button.Content = $timerObject.Tag.Content
            $timerObject.Tag.Button.IsHitTestVisible = $true
        })
        $revert.Start()
    }

    $startScan = {
        $state.Report = $null
        $state.StepsDone = 0
        $ui.Steps.Children.Clear()
        foreach ($name in $state.StepNames) { [void]$ui.Steps.Children.Add((New-StepView $name)) }
        $ui.Steps.Visibility = "Visible"
        $ui.FindingsPanel.Visibility = "Collapsed"
        $ui.PassedPanel.Visibility = "Collapsed"
        $ui.RingNumber.BeginAnimation([System.Windows.Controls.TextBlock]::TextProperty, $null)
        $ui.RingNumber.Text = "0"
        $ui.RingLabel.Text = "of $($state.StepNames.Count)"
        Set-Ring $ui 0 "#1F4E79"
        & $setBusy $true
        $ui.Verdict.Text = "Scanning this PC"
        $ui.Facts.Text = "Starting"
        $ui.Findings.ItemsSource = $null
        $ui.Passed.ItemsSource = $null
        $ui.PassedButton.Visibility = "Collapsed"
        $ui.SectionList.ItemsSource = $null
        $ui.Details.ItemsSource = $null
        $Script:ScannerConfig.CurrentSection = ""
        $Script:ScannerConfig.RunStamp = Get-Date -Format "yyyyMMdd-HHmmss"

        try {
            $state.Shell = New-BackgroundScan
            $state.Handle = $state.Shell.BeginInvoke()
            $timer.Start()
        }
        catch {
            $ui.Verdict.Text = "The scan could not start"
            $ui.Facts.Text = $_.Exception.Message
            & $setBusy $false
        }
    }

    $showReport = {
        $views = @(Get-FindingViews -Report $state.Report)
        $passed = @($views | Where-Object { $_.Level -eq "Passed" })
        $state.PassedCount = $passed.Count
        $ui.Verdict.Text = Get-VerdictText -Report $state.Report
        $facts = Get-FactsText -Report $state.Report
        $ui.Facts.Text = "$($facts.Computer)`n$($facts.Scan)"

        $score = $state.Report.HealthScore
        $color = switch ($state.Report.Overall) { "CRITICAL" { "#B3261E" } "WARNING" { "#C27A12" } "OK" { "#1D6B3E" } default { "#55616D" } }
        $ui.RingLabel.Text = "of 100"
        if ($null -eq $score) {
            $ui.RingNumber.Text = "n/a"
            Set-Ring $ui 0 $color
        }
        else {
            Start-ScoreCount $ui.RingNumber $score 900
            Set-Ring $ui ($score / 100) $color -Milliseconds 900
        }
        [System.Windows.Automation.AutomationProperties]::SetName($ui.RingValue, "Health score $(Format-HealthScore $score)")

        $ui.Steps.Visibility = "Collapsed"
        $ui.Findings.ItemsSource = @($views | Where-Object { $_.Level -ne "Passed" })
        if ($ui.Findings.Items.Count -gt 0) { $ui.FindingsPanel.Visibility = "Visible" }
        Show-RowsInTurn $ui.Findings
        $ui.Passed.ItemsSource = $passed
        $ui.PassedButton.Content = "Show $($passed.Count) passed checks"
        $ui.PassedButton.Visibility = "Visible"
        $ui.SectionList.ItemsSource = @(Get-ReportSectionNames -Report $state.Report)
        $ui.SectionList.SelectedIndex = 0
    }

    $timer.Add_Tick({
        if (-not $state.Handle.IsCompleted) {
            $current = $Script:ScannerConfig.CurrentSection
            if ($current) {
                $ui.Facts.Text = "Checking: $current"
                & $showSteps ([array]::IndexOf($state.StepNames, $current))
            }
            return
        }

        $timer.Stop()
        try {
            $state.Report = @($state.Shell.EndInvoke($state.Handle))[0]
            & $showReport
        }
        catch {
            $ui.Verdict.Text = "The scan failed"
            $ui.Facts.Text = $_.Exception.Message
        }
        finally {
            $state.Shell.Runspace.Dispose()
            $state.Shell.Dispose()
            $state.Shell = $null
            & $setBusy $false
        }
    })

    $ui.ScanButton.Add_Click({ & $startScan })

    $ui.PassedButton.Add_Click({
        $show = $ui.PassedPanel.Visibility -ne "Visible"
        $ui.PassedPanel.Visibility = if ($show) { "Visible" } else { "Collapsed" }
        if ($show) { Show-RowsInTurn $ui.Passed }
        $ui.PassedButton.Content = if ($show) { "Hide passed checks" } else { "Show $($state.PassedCount) passed checks" }
    })

    $ui.SectionList.Add_SelectionChanged({
        if ($null -eq $ui.SectionList.SelectedItem -or $null -eq $state.Report) { return }
        $ui.Details.ItemsSource = @(Get-SectionView -Report $state.Report -Name $ui.SectionList.SelectedItem)
        $ui.DetailScroll.ScrollToTop()
    })

    $ui.CopyButton.Add_Click({
        try {
            $safe = [bool]$ui.SafeCheck.IsChecked
            [System.Windows.Clipboard]::SetText((Get-SummaryText -Report $state.Report -Anonymized:$safe))
            & $confirm $ui.CopyButton "Copied"
            $ui.Notice.Text = if ($safe) { "Summary copied. Names and addresses are hidden, but read it before you share it." } else { "Summary copied. It may contain names and addresses." }
        }
        catch { $ui.Notice.Text = "The summary was not copied: $($_.Exception.Message)" }
    })

    $ui.SaveButton.Add_Click({
        try {
            $safe = [bool]$ui.SafeCheck.IsChecked
            $dialog = New-Object Microsoft.Win32.SaveFileDialog
            $dialog.InitialDirectory = [Environment]::GetFolderPath("Desktop")
            $dialog.FileName = [System.IO.Path]::GetFileNameWithoutExtension((Get-OutputPath -Directory "." -Format "HTML" -Anonymized:$safe))
            $dialog.Filter = "Web page (*.html)|*.html|Text file (*.txt)|*.txt|JSON file (*.json)|*.json"
            if (-not $dialog.ShowDialog($window)) { return }

            $format = [System.IO.Path]::GetExtension($dialog.FileName).TrimStart(".").ToUpperInvariant()
            if (@("HTML", "TXT", "JSON") -notcontains $format) { $format = @("HTML", "TXT", "JSON")[$dialog.FilterIndex - 1] }
            Write-ReportFile -Report $state.Report -Format $format -Path $dialog.FileName -Anonymized:$safe
            & $confirm $ui.SaveButton "Saved"
            $ui.Notice.Text = "Saved to $($dialog.FileName)"
        }
        catch { $ui.Notice.Text = "The report was not saved: $($_.Exception.Message)" }
    })

    $window.Add_ContentRendered({ & $startScan })
    $window.Add_Closed({
        $timer.Stop()
        # Closing the window during a scan: ask it to stop, without waiting for Windows to answer.
        if ($null -ne $state.Shell) { [void]$state.Shell.BeginStop($null, $null) }
    })

    [void]$window.ShowDialog()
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
    return
}

if ($NoGui) {
    $Formats = Resolve-ExportFormats -Formats $Formats
    $report = Get-SystemScannerReport

    if (-not $ExportDirectory) {
        $ExportDirectory = Join-Path (Get-Location) "reports"
    }

    $paths = Export-SystemScannerReport -Report $report -Directory $ExportDirectory -Formats $Formats -Anonymized:$Anonymized

    Write-Host (Get-HammadMirAsciiLogo)
    Write-Host "Status: $($report.Overall)"
    Write-Host "Health score: $(Format-HealthScore $report.HealthScore)"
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

    # "return", not "exit": exit would close the console when the script is started from a downloaded script block.
    return
}

Show-SystemScannerGui
