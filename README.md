# IT Support System Scanner

**See what is wrong with a Windows PC in one scan, with a suggested next step for each problem.**

[![Tests](https://github.com/soldercore/IT-Support-System-Scanner/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/soldercore/IT-Support-System-Scanner/actions/workflows/tests.yml)
![Windows PowerShell 5.1 and PowerShell 7](https://img.shields.io/badge/PowerShell-5.1%20and%207-1F4E79)

![The scanner ticks off each part of the PC, then shows a health score and the problems it found](docs/scan.gif)

<sub>Simulated data from a demo PC.</sub>

Made for helpdesk, endpoint support and first-line troubleshooting. One PowerShell file, nothing to install, and it only reads: it does not repair or change Windows.

## Run it

Open PowerShell and paste:

```powershell
irm https://raw.githubusercontent.com/soldercore/IT-Support-System-Scanner/main/main.ps1 | iex
```

This downloads the current `main.ps1` and runs it. To read the code first:

```powershell
git clone https://github.com/soldercore/IT-Support-System-Scanner.git
cd IT-Support-System-Scanner
.\main.ps1
```

It also runs without administrator rights. As administrator you get more, such as the BitLocker status.

## What it looks for

| Area | Gives a warning or worse when |
| --- | --- |
| Disk space | Less than 20% is free. Critical below 10% |
| Disk health | Windows reports a disk as anything but healthy |
| Crashes and faults | The System log shows unexpected shutdowns, blue screens, or disk and hardware errors in the last 3 days |
| Network | There is no IPv4 address, no default gateway, no DNS server, or no answer from DHCP |
| Antivirus | Defender is off and no other antivirus is active, or its signatures are older than 7 days |
| Firewall | A firewall profile is off |
| BitLocker | The Windows drive is not protected |
| Updates | The newest update that `Get-HotFix` lists is older than 45 days |
| Restart | A restart is pending, or the PC has been on for more than 7 days |
| Devices | A device has an error in Device Manager |
| Services | An important Windows service has stopped |
| Accounts | More than 5 members are local administrators |
| Battery | Less than 15% charge is left |

**System details** has the full data behind the findings: hardware, disks, network, security, updates, services and recent events.

![The System details tab, with a list of sections and the data for the selected one](docs/details.png)

## Read the result

| Value | Meaning |
| --- | --- |
| Health score | Starts at 100. A critical problem takes 25 points and a warning takes 10. Shown as `n/a` when fewer than half of the checks returned data |
| Critical, Warning | Problems, with a suggested next step |
| No data | Windows did not let the scanner read this. It does not affect the score |
| Note | Worth knowing, but common on healthy PCs. It does not affect the score |

## Share a report safely

**Hide names and addresses when saving or copying** is on from the start. It hides the names of the PC, user and domain, IP and MAC addresses, serial numbers, e-mail addresses and user folders, and leaves out the text of log events.

Free text can still hold something unexpected, so read a report before you send it.

## Use it from the command line

```powershell
.\main.ps1 -NoGui -Formats HTML,JSON -ExportDirectory C:\Reports -Anonymized
```

| Parameter | What it does |
| --- | --- |
| `-NoGui` | Scans without a window and writes report files |
| `-Formats` | `TXT`, `HTML` and `JSON`, one or more. The default is `TXT` |
| `-ExportDirectory` | Where the files go. The default is a `reports` folder where you are |
| `-Anonymized` | Hides names and addresses |
| `-SelfTest` | Checks the scanner's own functions, without scanning |

To use parameters without saving the script:

```powershell
$scanner = [scriptblock]::Create((irm https://raw.githubusercontent.com/soldercore/IT-Support-System-Scanner/main/main.ps1))
& $scanner -NoGui -Formats HTML -Anonymized
```

## Tests

```powershell
powershell.exe -NoProfile -File .\tests\run-tests.ps1
```

The tests use simulated Windows data, so they need no extra modules and change nothing on the PC. Every pull request also runs a real scan on Windows and operates the window: scan, copy, save and close.

## macOS

`mac-systemrapport.sh` is a small, separate report script for Mac, in Norwegian. It does not have the checks or the window described above.

## Author

Created by **Hammad Mir** · [hamad.no](https://hamad.no) · [GitHub](https://github.com/soldercore)

## License

There is no license file yet. You can read the code, but that alone does not give permission to copy, change or redistribute it.
