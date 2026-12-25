<#
.SYNOPSIS
    Runs the scanner's collectors and exports against simulated Windows data.

.DESCRIPTION
    Loads the functions from main.ps1 without starting a scan, replaces the Windows cmdlets with
    stand-ins, and checks the resulting report. Needs no modules and changes nothing on the machine,
    so it runs in Windows PowerShell 5.1 and in PowerShell 7 on any platform.

.EXAMPLE
    powershell.exe -NoProfile -File .\tests\run-tests.ps1
#>
[CmdletBinding()]
param([string]$ScannerPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Not a parameter default: $PSScriptRoot is empty there in Windows PowerShell 5.1.
if (-not $ScannerPath) { $ScannerPath = Join-Path (Split-Path -Parent $PSScriptRoot) "main.ps1" }

# ---- Load main.ps1: its settings and every function outside the GUI block ----
$parseErrors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $ScannerPath).Path, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw "main.ps1 does not parse: $($parseErrors[0].Message)" }

foreach ($statement in $ast.EndBlock.Statements) {
    $isFunction = $statement -is [System.Management.Automation.Language.FunctionDefinitionAst]
    $isConfig = $statement -is [System.Management.Automation.Language.AssignmentStatementAst] -and $statement.Left.Extent.Text -eq '$Script:ScannerConfig'
    if ($isFunction -or $isConfig) { . ([scriptblock]::Create($statement.Extent.Text)) }
}

# ---- Simulated machine: healthy, Norwegian Windows 11, elevated ----
enum FakeServiceState { Stopped = 1; Running = 4 }
enum FakeStartType { Automatic = 2; Manual = 3 }
enum FakeToggle { False = 0; True = 1 }

function New-FakeAdapter {
    param([int]$Index, [string]$Name, [string]$Address, [string]$Gateway)
    [pscustomobject]@{
        InterfaceIndex = $Index; NetConnectionID = $Name; Description = "Network card"
        IPAddress = @($Address, "fe80::1"); IPSubnet = @("255.255.255.0", "64")
        DefaultIPGateway = $(if ($Gateway) { @($Gateway, "fe80::ff") }); DNSServerSearchOrder = $(if ($Gateway) { @($Gateway) })
    }
}
function New-Machine {
    @{
        PendingPaths = @()
        PendingRename = $null
        Adapters = @(New-FakeAdapter 1 "Ethernet" "192.168.1.20" "192.168.1.1")
        RealTime = $true
        DefenderError = $null
        Antivirus = @([pscustomobject]@{ displayName = "Windows Defender"; pathToSignedProductExe = "windowsdefender://"; productState = 397568 })
        SystemEvents = @()
        ApplicationEvents = @()
        Hotfixes = @([pscustomobject]@{ HotFixID = "KB5000001"; Description = "Security Update"; InstalledOn = (Get-Date).AddDays(-10); InstalledBy = "NT AUTHORITY\SYSTEM" })
        Devices = @([pscustomobject]@{ Name = "Keyboard"; PNPClass = "Keyboard"; Status = "OK"; ConfigManagerErrorCode = 0; DeviceID = "HID\1" })
        ServicesStopped = @()
        FreeSpace = 300GB
        AllFail = $false
    }
}
$script:Machine = New-Machine

function Get-IsAdministrator { $true }
function Test-Path {
    param([Parameter(Position = 0)][string]$Path)
    if ($Path -like "HKLM:*") { return $script:Machine.PendingPaths -contains $Path }
    Microsoft.PowerShell.Management\Test-Path $Path
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$Path, [string]$Name)
    if ($Path -like "*\Session Manager") {
        if ($script:Machine.PendingRename) { return [pscustomobject]@{ PendingFileRenameOperations = $script:Machine.PendingRename } }
        return
    }
    [pscustomobject]@{ ComputerName = "PC-OLA" }
}
function Get-CimInstance {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Namespace, [string]$Filter)
    if ($script:Machine.AllFail) { throw "Access denied" }
    switch ($ClassName) {
        "Win32_OperatingSystem" { [pscustomobject]@{ LastBootUpTime = (Get-Date).AddHours(-5); Caption = "Microsoft Windows 11 Pro"; Version = "10.0.26100"; BuildNumber = "26100"; OSArchitecture = "64-bit"; InstallDate = (Get-Date).AddYears(-1); ProductType = 1 } }
        "Win32_ComputerSystem" { [pscustomobject]@{ Domain = "WORKGROUP"; TotalPhysicalMemory = 32GB; Manufacturer = "ACME"; Model = "X1"; PCSystemTypeEx = 2 } }
        "Win32_Processor" { [pscustomobject]@{ Name = "CPU"; NumberOfCores = 8; NumberOfLogicalProcessors = 16 } }
        "Win32_BIOS" { [pscustomobject]@{ SMBIOSBIOSVersion = "1.0"; SerialNumber = "SERIAL-9" } }
        "Win32_BaseBoard" { [pscustomobject]@{ Manufacturer = "ACME"; Product = "B1" } }
        "Win32_VideoController" { [pscustomobject]@{ Name = "GPU"; DriverVersion = "32.0.15.6094"; AdapterRAM = [uint32]4293918720; Status = "OK"; CurrentHorizontalResolution = 1920; CurrentVerticalResolution = 1080 } }
        "Win32_LogicalDisk" { [pscustomobject]@{ DeviceID = "C:"; FreeSpace = $script:Machine.FreeSpace; Size = 500GB; VolumeName = "System"; FileSystem = "NTFS" } }
        "Win32_PnPEntity" { $script:Machine.Devices }
        "Win32_Battery" { }
        { $_ -like "Win32_NetworkAdapter*" } { $script:Machine.Adapters }
        "AntiVirusProduct" { $script:Machine.Antivirus }
        default { throw "Unexpected class $ClassName" }
    }
}
function Get-PhysicalDisk { if ($script:Machine.AllFail) { throw "Access denied" }; [pscustomobject]@{ FriendlyName = "SSD"; MediaType = "SSD"; HealthStatus = "Healthy"; OperationalStatus = @("OK"); Size = 512GB } }
function Get-NetAdapter { [pscustomobject]@{ Name = "Ethernet"; Status = "Up"; LinkSpeed = "1 Gbps"; MacAddress = "AA-BB-CC-DD-EE-FF"; DriverInformation = "Driver" } }
function Get-MpComputerStatus {
    if ($script:Machine.AllFail) { throw "Access denied" }
    if ($script:Machine.DefenderError) { throw $script:Machine.DefenderError }
    [pscustomobject]@{ RealTimeProtectionEnabled = $script:Machine.RealTime; AntivirusSignatureLastUpdated = (Get-Date).AddDays(-1); AMServiceEnabled = $true; AntivirusEnabled = $true; BehaviorMonitorEnabled = $true; IoavProtectionEnabled = $true; NISEnabled = $true; QuickScanAge = 1; FullScanAge = [uint32]::MaxValue }
}
function Get-NetFirewallProfile {
    param([string]$PolicyStore)
    if ($script:Machine.AllFail) { throw "Access denied" }
    foreach ($name in "Domain", "Private", "Public") { [pscustomobject]@{ Name = $name; Enabled = [FakeToggle]::True; DefaultInboundAction = "Block"; DefaultOutboundAction = "Allow" } }
}
function Get-BitLockerVolume { if ($script:Machine.AllFail) { throw "Access denied" }; [pscustomobject]@{ MountPoint = "C:"; VolumeType = "OperatingSystem"; ProtectionStatus = "On"; VolumeStatus = "FullyEncrypted"; EncryptionMethod = "XtsAes128"; LockStatus = "Unlocked" } }
function Get-HotFix { if ($script:Machine.AllFail) { throw "Access denied" }; $script:Machine.Hotfixes }
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    if ($script:Machine.AllFail) { return }
    $state = if ($script:Machine.ServicesStopped -contains $Name) { [FakeServiceState]::Stopped } else { [FakeServiceState]::Running }
    [pscustomobject]@{ Name = $Name; DisplayName = $Name; Status = $state; StartType = [FakeStartType]::Automatic }
}
function Get-LocalGroupMember {
    [CmdletBinding()] param([string]$Group, [string]$SID)
    if ($script:Machine.AllFail) { throw "Access denied" }
    # The group is called "Administratorer" on Norwegian Windows; only the SID is the same everywhere.
    if ($Group) { throw "Group $Group was not found." }
    [pscustomobject]@{ Name = "PC-OLA\ola"; ObjectClass = "User"; PrincipalSource = "Local" }
}
function Get-WinEvent {
    [CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents)
    if ($script:Machine.AllFail) { throw "Access denied" }
    $events = if ($FilterHashtable.LogName -eq "System") { $script:Machine.SystemEvents } else { $script:Machine.ApplicationEvents }
    if (@($events).Count -eq 0) {
        # What Windows does when nothing matches: an error, not an empty result.
        $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([Exception]::new("No events were found that match the specified selection criteria."), "NoMatchingEventsFound", "ObjectNotFound", $null))
    }
    @($events) | Select-Object -First $MaxEvents
}

# ---- Test helpers ----
$script:PassCount = 0
$script:FailCount = 0
function Test-That {
    param([string]$Name, [scriptblock]$Body)
    try {
        $result = & $Body
        if ($result -is [bool] -and $result) { $script:PassCount++; Write-Host "PASS  $Name"; return }
        $script:FailCount++; Write-Host "FAIL  $Name (got: $result)"
    }
    catch { $script:FailCount++; Write-Host "FAIL  $Name (threw: $($_.Exception.Message))" }
}
function Get-Scan { param([hashtable]$With = @{}) $script:Machine = New-Machine; foreach ($key in $With.Keys) { $script:Machine[$key] = $With[$key] }; Get-SystemScannerReport }
function Get-CheckStatus { param($Report, [string]$Name) (@($Report.Checks | Where-Object { $_.Name -like $Name } | ForEach-Object { $_.Status }) -join ",") }
function New-FakeEvent { param([string]$Provider, [int]$Id, [int]$Level = 2) [pscustomobject]@{ TimeCreated = Get-Date; ProviderName = $Provider; Id = $Id; Level = $Level; LevelDisplayName = "Feil"; Message = "C:\Users\ola\x.txt" } }

$env:COMPUTERNAME = "PC-OLA"; $env:USERNAME = "ola"; $env:USERDOMAIN = "PC-OLA"
$out = Join-Path ([System.IO.Path]::GetTempPath()) ("scanner-tests-" + [guid]::NewGuid().ToString("N"))

try {
    # ---- A healthy machine ----
    $healthy = Get-Scan
    Test-That "healthy machine: overall OK" { $healthy.Overall -eq "OK" }
    Test-That "healthy machine: every check returns data" { $healthy.CoveragePercent -eq 100 }
    Test-That "healthy machine: score 100" { $healthy.HealthScore -eq 100 }
    Test-That "no pending reboot is OK, not UNKNOWN" { (Get-CheckStatus $healthy "Pending reboot") -eq "OK" }
    Test-That "no system events is OK, not UNKNOWN" { (Get-CheckStatus $healthy "System event errors") -eq "OK" }
    Test-That "administrators are found on non-English Windows" { (Get-CheckStatus $healthy "Local administrators") -eq "INFO" }
    Test-That "a 4 GB WMI ceiling is not shown as the exact memory size" { [string]@($healthy.Sections["Graphics"])[0].AdapterRAMGB -like "4 or more*" }

    # ---- Findings ----
    $reboot = Get-Scan @{ PendingPaths = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") }
    Test-That "one reboot marker gives WARNING" { (Get-CheckStatus $reboot "Pending reboot") -eq "WARNING" }
    $rename = Get-Scan @{ PendingRename = @("\??\C:\temp\a", "") }
    Test-That "pending file renames alone give INFO" { (Get-CheckStatus $rename "Pending reboot") -eq "INFO" }

    $hostOnly = New-FakeAdapter 2 "vEthernet (Default Switch)" "172.20.0.1"
    $virtual = Get-Scan @{ Adapters = @((New-Machine).Adapters[0], $hostOnly) }
    Test-That "a virtual adapter without gateway does not break the network section" { @($virtual.Sections["Network"]).Count -eq 2 -and (Get-CheckStatus $virtual "Default gateway") -eq "OK" -and $virtual.HealthScore -eq 100 }
    Test-That "an adapter that Windows lists twice does not break the network section" { (Get-CheckStatus (Get-Scan @{ Adapters = @((New-Machine).Adapters[0], (New-Machine).Adapters[0]) }) "Default gateway") -eq "OK" }
    Test-That "the network section shows IPv4 only, under the adapter's name" { $net = @($healthy.Sections["Network"])[0]; $net.Interface -eq "Ethernet" -and $net.IPv4 -eq "192.168.1.20" -and $net.Subnet -eq "255.255.255.0" -and $net.Gateway -eq "192.168.1.1" }
    $noGateway = Get-Scan @{ Adapters = @($hostOnly) }
    Test-That "no gateway on any adapter gives WARNING" { (Get-CheckStatus $noGateway "Default gateway") -eq "WARNING" }
    $unusedPort = New-FakeAdapter 3 "Ethernet 2" "169.254.10.4"
    Test-That "a 169.254 address gives WARNING" { (Get-CheckStatus (Get-Scan @{ Adapters = @($unusedPort) }) "DHCP address*") -eq "WARNING" }

    Test-That "a 169.254 address on an unused port gives INFO" { (Get-CheckStatus (Get-Scan @{ Adapters = @((New-Machine).Adapters[0], $unusedPort) }) "DHCP address*") -eq "INFO" }

    $otherAv = [pscustomobject]@{ displayName = "Other AV"; pathToSignedProductExe = "C:\ProgramData\Other\av.exe"; productState = 266240 }
    Test-That "Defender off with another active antivirus is not CRITICAL" { (Get-CheckStatus (Get-Scan @{ RealTime = $false; Antivirus = @($otherAv) }) "Defender realtime protection") -eq "INFO" }
    Test-That "Defender service stopped with another active antivirus is not UNKNOWN" { (Get-Scan @{ DefenderError = "0x800106ba"; Antivirus = @($otherAv) }).Overall -eq "OK" }
    Test-That "Defender off with no other antivirus is CRITICAL" { (Get-CheckStatus (Get-Scan @{ RealTime = $false; Antivirus = @([pscustomobject]@{ displayName = "Windows Defender"; pathToSignedProductExe = "x"; productState = 393472 }) }) "Defender realtime protection") -eq "CRITICAL" }

    Test-That "ordinary system errors give INFO" { (Get-CheckStatus (Get-Scan @{ SystemEvents = @(New-FakeEvent "Service Control Manager" 7031) }) "System event errors") -eq "INFO" }
    Test-That "a disk error gives WARNING" { (Get-CheckStatus (Get-Scan @{ SystemEvents = @(New-FakeEvent "disk" 7) }) "System event errors") -eq "WARNING" }
    Test-That "an unexpected shutdown gives WARNING" { (Get-CheckStatus (Get-Scan @{ SystemEvents = @(New-FakeEvent "Microsoft-Windows-Kernel-Power" 41 1) }) "System event errors") -eq "WARNING" }
    $shutdowns = Get-Scan @{ SystemEvents = @((New-FakeEvent "EventLog" 6008), (New-FakeEvent "Microsoft-Windows-Kernel-Power" 41 1), (New-FakeEvent "EventLog" 6008), (New-FakeEvent "Microsoft-Windows-Kernel-Power" 41 1)) }
    Test-That "one shutdown logged twice is counted once" { @($shutdowns.Checks | Where-Object { $_.Name -eq "System event errors" })[0].Details -like "*2 x unexpected shutdown (event 41, 6008)*" }
    Test-That "a hotfix without a date does not hide a dated one" { (Get-CheckStatus (Get-Scan @{ Hotfixes = @([pscustomobject]@{ HotFixID = "KB1"; Description = "Update"; InstalledOn = $null; InstalledBy = "" }, (New-Machine).Hotfixes[0]) }) "Latest reported hotfix") -eq "OK" }
    $disabled = [pscustomobject]@{ Name = "Camera"; PNPClass = "Camera"; Status = "Error"; ConfigManagerErrorCode = 22; DeviceID = "USB\1" }
    Test-That "a device the user disabled gives INFO" { (Get-CheckStatus (Get-Scan @{ Devices = @($disabled) }) "Driver/device problems") -eq "INFO" }
    Test-That "a stopped critical service gives WARNING" { (Get-CheckStatus (Get-Scan @{ ServicesStopped = @("Dhcp") }) "Service Dhcp") -eq "WARNING" }

    $failed = Get-Scan @{ AllFail = $true }
    Test-That "a scan that read almost nothing has no health score" { $null -eq $failed.HealthScore -and $failed.Overall -eq "UNKNOWN" }
    Test-That "a scan that read almost nothing still renders" { (Convert-ReportToText -Report $failed) -match "n/a" -and (Convert-ReportToHtml -Report $failed) -match "n/a" }

    Test-That "7% free disk space is CRITICAL" { (Get-CheckStatus (Get-Scan @{ FreeSpace = 35GB }) "Disk space (C:)") -eq "CRITICAL" }

    # ---- Exports ----
    $shared = Get-Scan @{ PendingPaths = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"); Antivirus = @($otherAv); SystemEvents = @(New-FakeEvent "disk" 7) }
    foreach ($safe in $false, $true) {
        $mode = if ($safe) { "safe-share" } else { "raw" }
        $files = @(Export-SystemScannerReport -Report $shared -Directory $out -Formats TXT, HTML, JSON -Anonymized:$safe)
        Test-That "$mode export: three files" { $files.Count -eq 3 }
        Test-That "$mode JSON is valid" { $null -ne (Get-Content -Raw $files[2] | ConvertFrom-Json).Meta }
        Test-That "$mode JSON lists the checks as an array" { @((Get-Content -Raw $files[2] | ConvertFrom-Json).Checks).Count -eq $shared.Counts.TOTAL }
        Test-That "$mode JSON names service states" { (Get-Content -Raw $files[2]) -match '"Status":\s+"Running"' }
        Test-That "$mode TXT names service states" { (Get-Content -Raw $files[0]) -match 'Status\s+: Running' }
        Test-That "$mode HTML keeps its table structure" { $html = Get-Content -Raw $files[1]; [regex]::Matches($html, "<tr").Count -eq [regex]::Matches($html, "</tr>").Count -and [regex]::Matches($html, "<td").Count -eq [regex]::Matches($html, "</td>").Count }
        if ($safe) {
            foreach ($file in $files) {
                $content = Get-Content -Raw $file
                foreach ($secret in "PC-OLA", "\bola\b", "SERIAL-9", "192\.168\.1", "AA-BB-CC") {
                    Test-That "safe-share $([System.IO.Path]::GetExtension($file)) does not contain $secret" { $content -notmatch $secret }
                }
            }
        }
    }

    # Free text that reaches a safe-share report through an error message.
    $script:Machine = New-Machine
    $leaky = Get-SystemScannerReport
    $leaky.Checks[0].Details = "Failed for O'Brien at C:\Users\kim\a.txt and \\FILESRV\home\kim, kim@example.com"
    $leaky.Meta.UserName = "O'Brien"
    $leakyFiles = @(Export-SystemScannerReport -Report $leaky -Directory (Join-Path $out "leaky") -Formats TXT, HTML, JSON -Anonymized)
    foreach ($file in $leakyFiles) {
        Test-That "free text is redacted in $([System.IO.Path]::GetExtension($file))" { (Get-Content -Raw $file) -notmatch "Brien|\bkim\b|FILESRV" }
    }
    $leaky.Meta.UserName = "kim"; $leaky.Checks[0].Details = "Profile for kim could not be read"
    Test-That "a three-letter user name is redacted" { (Convert-ReportToText -Report $leaky -Anonymized) -notmatch "\bkim\b" }

    $protect = { param($Text) Protect-ReportText -Text $Text -Report $healthy }
    foreach ($address in "2001:db8::1", "fe80::1c2:3ff:fe04:5%12", "::1", "2001:db8:1:2:3:4:5:6", "fe80::") {
        Test-That "IPv6 address $address is redacted" { (& $protect "at $address now") -match "^at \[IPV6-REDACTED\](%12)? now$" }
    }
    Test-That "clock times are not taken for addresses" { (& $protect "2026-12-25 04:18:21") -eq "2026-12-25 04:18:21" }

    # ---- Texts in the window ----
    Test-That "the verdict counts problems" { (Get-VerdictText -Report $shared) -eq "2 warnings" -and (Get-VerdictText -Report $healthy) -eq "No problems found" }
    Test-That "a scan with little data is not called problem-free" { (Get-VerdictText -Report $failed) -eq "Too few checks returned data" }
    Test-That "every check is shown once in the window" { @(Get-FindingViews -Report $shared).Count -eq $shared.Counts.TOTAL }
    Test-That "every section can be shown in the window" { @(Get-ReportSectionNames -Report $shared | Where-Object { @(Get-SectionView -Report $shared -Name $_).Count -eq 0 }).Count -eq 0 }
    Test-That "the copied summary hides names" { (Get-SummaryText -Report $shared -Anonymized) -notmatch "PC-OLA" -and (Get-SummaryText -Report $shared) -match "PC-OLA" }
    Test-That "the window knows every scan step, in order" { (@(Get-ScanStepNames) -join "|") -eq (@(Get-ReportSectionNames -Report $healthy) -join "|") }
    Test-That "the window layout is valid XML" { $null -ne ([xml](Get-WindowXaml)).Window }

    # ---- Background scan, used by the window ----
    Test-That "a scan in the background gives a full report" {
        $script:Machine = New-Machine
        $shell = New-BackgroundScan
        try {
            $shell.Runspace.SessionStateProxy.SetVariable("Machine", $script:Machine)
            $report = @($shell.EndInvoke($shell.BeginInvoke()))[0]
            $report.Overall -eq "OK" -and $report.CoveragePercent -eq 100
        }
        finally { $shell.Runspace.Dispose(); $shell.Dispose() }
    }

    # ---- Command line ----
    Test-That "formats given as one comma-separated string are accepted" { ((Resolve-ExportFormats -Formats "txt,HTML, json") -join ",") -eq "TXT,HTML,JSON" }
    Test-That "an unknown format is refused" { try { Resolve-ExportFormats -Formats "PDF" | Out-Null; $false } catch { $_.Exception.Message -match "PDF" } }
    Test-That "Get-Help shows the description" { (Get-Help (Resolve-Path $ScannerPath).Path).Synopsis -match "IT Support System Scanner" }
    Test-That "built-in self-test passes" { (Invoke-ScannerSelfTest) -match "OK" }
}
finally {
    if (Microsoft.PowerShell.Management\Test-Path $out) { Remove-Item -Path $out -Recurse -Force }
}

Write-Host ""
Write-Host "$script:PassCount passed, $script:FailCount failed"
if ($script:FailCount -gt 0) { exit 1 }
