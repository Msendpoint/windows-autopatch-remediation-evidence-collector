# Windows Autopatch Report Evidence Collector (MDM + Update Policy + WU Logs)

> Collects high-signal local evidence (MDM policy application events, effective Update policy hive values, and optional Windows Update traces) to reconcile Autopatch report mismatches with device reality.

## Overview

This PowerShell project was extracted from an article on [MSEndpoint.com](https://msendpoint.com) and is part of the professional automation portfolio.

### Quick Start

```powershell
# Clone the repository
git clone https://github.com/Msendpoint/windows-autopatch-remediation-evidence-collector.git
cd windows-autopatch-remediation-evidence-collector

# One-click install & run (checks prerequisites, installs modules, launches main script)
.\Install.ps1
```

## Tech Stack

PowerShell, Microsoft Graph, Intune (optional), Windows Event Log, Windows Update

## Requirements

- PowerShell 7.0 or later
- Microsoft Graph CLI (if applicable)
- Appropriate administrative permissions

## About the Author

**Souhaiel Morhag** — Microsoft 365 & Intune Automation Specialist

- 🌐 **Blog**: [https://msendpoint.com](https://msendpoint.com) — Enterprise endpoint management insights
- 📚 **Academy**: [MSEndpoint Academy](https://app.msendpoint.com/academy) — Professional training & certifications
- 💼 **LinkedIn**: [Souhaiel Morhag](https://linkedin.com/in/souhaiel-morhag) — Connect for collaboration
- 🐙 **GitHub**: [@Msendpoint](https://github.com/Msendpoint)

## Source Article

This project originated from:
**[Windows Autopatch Reports: Better Remediation Guidance](https://msendpoint.com/article/windows-autopatch-reports-remediation-guidance)**

Published on MSEndpoint.com — Enterprise endpoint management blog

## License

MIT License — see [LICENSE](LICENSE) for details.