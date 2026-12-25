# IT Support System Scanner

> Fast, structured Windows diagnostics for IT support and troubleshooting.

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue)
![Windows](https://img.shields.io/badge/Platform-Windows-0078D4)
![Status](https://img.shields.io/badge/Status-Active-success)

A PowerShell-based diagnostic tool that collects useful Windows system information, highlights problems and generates support reports.

Built for helpdesk, endpoint support and first-line troubleshooting.

---

## Quick Run

Open **PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/soldercore/IT-Support-System-Scanner/main/main.ps1 | iex
```

To use parameters, or to keep the scanner's strict error settings out of your PowerShell window, run it as a script block:

```powershell
$scanner = [scriptblock]::Create((irm https://raw.githubusercontent.com/soldercore/IT-Support-System-Scanner/main/main.ps1))
& $scanner -NoGui -Formats HTML,JSON -Anonymized
```

> This downloads and executes the current `main.ps1` directly from this repository.  
> If you prefer to inspect the script first, clone or download the repository instead.

---

## What it checks

The scanner collects diagnostic information across areas such as:

- Windows and hardware
- CPU, RAM and storage
- Physical disk health
- Network configuration
- Network adapters
- Microsoft Defender
- Windows Firewall
- BitLocker
- Windows updates
- Device Manager problems
- Important Windows services
- Local administrators
- Pending reboot state
- Battery status
- Recent system and application events

It also produces:

- Overall status
- Health score
- Actionable findings
- Recommended next steps

### How to read the result

| Value | Meaning |
| --- | --- |
| Overall status | The most serious result: `CRITICAL`, `WARNING`, `UNKNOWN` or `OK` |
| Health score | Starts at 100. Each critical finding takes 25 points and each warning 10. Shown as `n/a` when fewer than half of the checks returned data |
| Check coverage | How many of the checks returned data |

`INFO` findings do not affect the score. They cover things that are common on healthy machines, such as ordinary errors in the System log, or Defender being off because another antivirus is active.

---

## GUI

Run:

```powershell
.\main.ps1
```

The window shows the problems first, each with a suggested next step. Checks that passed are folded away, and **System details** holds the full data. From the window you can scan again, copy a summary for a support case, and save the report as HTML, TXT or JSON.

**Hide names and addresses when saving or copying** is on by default. Read the result before you share it.

---

## Command line

Run without the GUI:

```powershell
.\main.ps1 -NoGui
```

By default, reports are written to a `reports` folder.

### Export formats

Supported formats:

- TXT
- HTML
- JSON

Example:

```powershell
.\main.ps1 -NoGui -Formats TXT,HTML,JSON
```

Custom output directory:

```powershell
.\main.ps1 -NoGui -ExportDirectory C:\Reports -Formats HTML,JSON
```

---

## Privacy-safe export

Reports may contain device, account and network information that should not be shared publicly.

Use anonymized export when a report needs to be shared:

```powershell
.\main.ps1 -NoGui -Formats TXT,HTML,JSON -Anonymized
```

The scanner applies redaction to common identifiers before writing the shared report.

Because diagnostic data can contain unpredictable free-text values, always review a report before sending it outside the intended support context.

---

## Administrator rights

Administrator rights are **not required to run the scanner**.

Without elevation, the scanner continues with the information Windows allows it to read.

Running as Administrator can provide more complete information for areas such as:

- BitLocker
- Security information
- Device information
- Event logs

The scanner reports unavailable information instead of failing the entire scan.

---

## Self-test

Run the built-in smoke test with:

```powershell
.\main.ps1 -SelfTest
```

This verifies important internal scanner functions before normal use.

The full test suite runs the collectors and exports against simulated Windows data. It needs no extra modules:

```powershell
powershell.exe -NoProfile -File .\tests\run-tests.ps1
```

---

## Diagnostic by design

The scanner is designed to inspect and report system state rather than automatically repair or modify Windows configuration.

Normal diagnostic collection does not intentionally change:

- Security settings
- Firewall configuration
- Defender configuration
- Windows Update configuration
- Services
- Registry configuration

Report files are created only when export is requested.

---

## Example workflow

```text
Run scanner
    ↓
Collect diagnostics
    ↓
Evaluate checks
    ↓
Health summary
    ↓
Actionable findings
    ↓
TXT / HTML / JSON report
```

The goal is to give a technician a useful first overview before deeper troubleshooting or escalation.

---

## macOS

The repository also contains:

```text
mac-systemrapport.sh
```

This is a smaller macOS reporting utility and does not currently provide feature parity with the Windows scanner.

---

## Project structure

```text
IT-Support-System-Scanner/
├── main.ps1
├── mac-systemrapport.sh
├── tests/run-tests.ps1
└── README.md
```

`main.ps1` contains the Windows scanner, GUI and CLI modes, diagnostic checks, scoring, report generation, privacy filtering and self-test functionality.

---

## Install locally

```powershell
git clone https://github.com/soldercore/IT-Support-System-Scanner.git
cd IT-Support-System-Scanner
.\main.ps1
```

This is the recommended approach when you want to inspect the source before execution.

---

## Status

**Active**

The scanner is usable today and continues to evolve as a practical Windows support and diagnostic tool.

---

## Author

Created by **Hammad Mir**

[hamad.no](https://hamad.no) · [GitHub](https://github.com/soldercore)

---

## License

No license file is currently included.

Publicly accessible source code should not be interpreted as permission to copy, modify or redistribute the project without a license.
