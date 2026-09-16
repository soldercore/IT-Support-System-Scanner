# IT Support System Scanner

> A PowerShell-based Windows diagnostics tool for fast, structured first-line troubleshooting and support reporting.

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue)
![Windows](https://img.shields.io/badge/Platform-Windows-0078D4)
![Status](https://img.shields.io/badge/Status-Active-success)
![Source](https://img.shields.io/badge/Source-Public-informational)

---

## Overview

**IT Support System Scanner** collects useful Windows diagnostic information and turns it into a structured support report.

It is built for situations where you need a quick overview of a device before troubleshooting further or escalating a case.

The scanner can inspect areas such as:

- System and hardware information
- Disk and storage health
- BitLocker status
- Microsoft Defender
- Windows Firewall
- Windows Update
- Services
- Pending reboot state
- Event logs
- General device health

Each check can contribute to a simple **health score** and, where relevant, provide recommendations that make the report easier to act on.

The tool is diagnostic by design: it reads system state without intentionally changing Windows system settings.

---

## Features

### Windows GUI

Run the scanner normally to open the Windows Forms interface.

```powershell
.\main.ps1
```

The GUI provides an easier way to run diagnostics, inspect results and export reports.

### Command-line mode

The scanner can also run without the graphical interface:

```powershell
.\main.ps1 -NoGui
```

This is useful for technicians, automation and repeatable support workflows.

### Report export

Reports can be exported as:

- TXT
- HTML
- JSON

Example:

```powershell
.\main.ps1 -NoGui -Format HTML
```

### Health scoring

The scanner calculates a health score from the collected checks to provide a quick indication of the device's overall condition.

The score is intended as a troubleshooting aid, not as a replacement for technical investigation.

### Anonymized export

Reports can be exported with rule-based redaction of common identifiers such as:

- Computer and user names
- IP addresses
- MAC addresses
- SIDs
- GUIDs

This can make reports safer to share during troubleshooting.

> Redaction is rule-based and should not be treated as a guarantee that every possible identifier has been removed. Review sensitive reports before sharing them.

### Self-test

A built-in self-test checks important parts of the scanner itself:

```powershell
.\main.ps1 -SelfTest
```

The self-test is intended as a lightweight integrity/smoke check rather than a complete end-to-end validation of every Windows diagnostic source.

---

## Requirements

- Windows
- Windows PowerShell 5.1 or newer
- PowerShell script execution permitted by your local policy

Administrator rights are **not required to start the scanner**.

However, running it as Administrator can provide more complete information for areas such as:

- BitLocker
- Device information
- Security information
- Event logs

Without elevation, unavailable checks are handled gracefully instead of preventing the entire report from running.

---

## Recommended installation

For security and transparency, download or clone the repository and inspect the script before running it.

### Clone with Git

```powershell
git clone https://github.com/soldercore/IT-Support-System-Scanner.git
cd IT-Support-System-Scanner
```

Then run:

```powershell
.\main.ps1
```

### Download manually

You can also download the repository as a ZIP from GitHub, extract it and run `main.ps1` locally.

This approach is preferred over piping remote code directly into PowerShell because you can inspect exactly what will execute first.

---

## Usage examples

### Open the GUI

```powershell
.\main.ps1
```

### Run without the GUI

```powershell
.\main.ps1 -NoGui
```

### Run the self-test

```powershell
.\main.ps1 -SelfTest
```

### Export a report

```powershell
.\main.ps1 -NoGui -Format JSON
```

See the script parameters for the currently supported export and anonymization options.

---

## What the scanner does not do

The project intentionally focuses on diagnostics and reporting.

It does not aim to:

- Automatically repair every detected issue
- Replace professional troubleshooting
- Guarantee that every security problem is detected
- Guarantee complete anonymization of exported data
- Modify Windows security or system configuration as part of normal diagnostic collection

The goal is to provide a useful and structured starting point for support work.

---

## macOS

The repository also contains a separate macOS reporting script:

```text
mac-systemrapport.sh
```

It provides a smaller diagnostic report for macOS.

It is a separate utility and does **not** currently provide feature parity with the Windows scanner.

---

## Project structure

```text
IT-Support-System-Scanner/
├── main.ps1
├── mac-systemrapport.sh
└── README.md
```

`main.ps1` contains the primary Windows scanner, including the diagnostic collection, GUI/CLI paths, health scoring, report generation, redaction and self-test functionality.

---

## Use cases

The scanner can be useful for:

- IT support
- Helpdesk troubleshooting
- Endpoint diagnostics
- Field support
- Device health checks
- Collecting information before escalation
- Producing structured troubleshooting reports
- Creating a repeatable first-look support workflow

---

## Security philosophy

Support tools often need access to detailed system information.

This project therefore follows a few simple principles:

- Collect only what is useful for diagnostics
- Avoid changing system settings during normal scanning
- Continue gracefully when privileged information is unavailable
- Make report contents inspectable
- Support redaction before sharing reports
- Keep the source publicly inspectable

The scanner is designed to assist a technician, not replace their judgement.

---

## Status

**Active**

The project is usable today and continues to evolve as a practical diagnostics and support tool.

---

## Author

Created by **Hammad Mir**.

- Website: [hamad.no](https://hamad.no)
- GitHub: [@soldercore](https://github.com/soldercore)

---

## License

No license file is currently included in the repository.

Until a license is added, the public source should not be assumed to grant permission for unrestricted copying, modification or redistribution.
