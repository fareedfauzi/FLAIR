# FOREN6

<img width="4889" height="5382" alt="mermaid-diagram-1794754092621" src="https://github.com/user-attachments/assets/bcd364b4-701e-454e-a5b5-4403bbd18478" />

# Notes
```
Forensics triage
# Windows
https://github.com/cristianzsh/triager
https://github.com/Yamato-Security/takajo
https://github.com/Yamato-Security/WELA
https://github.com/Yamato-Security/hayabusa - https://github.com/ahmedkhlief/APT-Hunter - https://github.com/WithSecureOpenSource/chainsaw
https://github.com/Yamato-Security/juntei
Live command script 
gkape - aralez
thor
MRC
Autoruns - Reghunter - Hollows Hunter - Persistence Sniper
skills.md
https://github.com/r3nzsec/irflow-timeline
https://github.com/calebevans/mulder
https://github.com/dfirvault/ForensIQ
https://github.com/Eurt-labs/AI-DFIR
https://github.com/MoShouSecurity/Easy_Analyzer/blob/main/README.en.md
https://github.com/Ganron007/DFIR-Nexus

FTK Imager - Autopsy
Arsenal Image Mounter
Volatility - Memproc

# AI
https://github.com/efij/AgentDFIR

# Cloud
https://github.com/Yamato-Security/suzaku
https://github.com/Yamato-Security/senrigan

# Linux
https://github.com/Yamato-Security/iwatobi
Scanux
Aralez - UAC - Fennec

# Remote
Velociraptor
https://github.com/google/grr

```

# Playbook
```
# Playbook DFIR
- Interview questions
- Documentations
- Notes + Checklist
- Flow Chart

# Endpoint Collector
## Windows
- BitLocker Detector
- Disk Imager (FTK Imager)
- Memory Dump (MRC)
- Artifacts Collector (gKAPE, Aralez, Custom)
- Live forensics scripts (Custom)
- Live forensics scanner
	- All in one = Thor
	- Proces = HollowsHunter, Moneta
	- Persistence + registry = Autorunsc, RegHunter, PersistenceSniper
## Linux
- Artifacts Collector - Scanux
- Disk imaging = dd command
- Memory imaging = AVML, LIME

# Client logs
- AD logs
- SIEM Dashboard
- EDR logs / Dashboard
- Logs
	- Firewall logs
	- DNS server logs
	- Proxy server logs
	- Mail Security logs
	- Mail server logs
	- VPN logs
	- IDS / IPS / Zeek logs
	- Netflow
	- WAF logs
- M365 and Entra ID
	- Entra interactive sign-ins
	- Entra non-interactive sign-ins
	- Entra audit logs
	- Exchange mailbox audit
	- Exchange message trace
	- Microsoft 365 Unified Audit Log
	- SharePoint / OneDrive audit
	- OAuth / enterprise applications
	- Microsoft Defender for Office
	- Microsoft Graph activity
	- Entra risk detections
- VMware logs
- HyperV logs
- Backup server logs
- File Server logs
- Microsoft Intune logs
- Database server logs
- DLP logs

# Processing (Normalized. In report mostly we use table)
## Windows
- Event Log Analysis = Hayabusa + Takajo, Chainsaw, APT-Hunter, WELA
- Windows Artifacts Analysis = Juntei, Triager, Eric Zimmerman Tools
- Memory Forensics = MemProcFS-Analyzer
- Live forensics results
- Third-party Windows apps analysis
- Timeline = IRFlow Timeline + Plaso + log2timeline

## Linux
- Memory Forensics = Volatility3
- Linux logs
- Linux artifacts (all files)
- iwatobi


# Manual Analysis (Finding screenshot)
- Logs Analysis = Splunk, Elastic
- Image mounter = Arsenal Image Mounter
- Disk image E01 = Autopsy / FTK Imager (last one based on findings)

# AI Forensics
- Artifacts skills
	- Execution and user activity
	- Filesystem and registry
	- Memory and application artifacts
	- Exported Logs analysis
- Investigation skills
	- Malware execution
	- Persistence
	- Initial Access
	- Lateral Movement
	- Credential Access
	- Exfiltration
	- Anti-Forensics
	- Attack reconstruction
	- Malware Analysis
	- Threat Intelligence (Attribution-focused)
	
# Correlation and Validation
- Cross check findings
- Identify gaps
- What missing
- Human Review

# Reporting
- Executive Summary
- Incident Background
- Scope of Investigation
	- Engagement Timeline
	- Collected Evidence
	- Investigation methodology and Activities
- Overall Forensics Assestment
	- Attack chain overview
- Chronology and Timeline of Incident
- Technical Analysis Findings
- Conclusion
- Recommendations
- Indicator of Compromised
- MITRE ATT&CK
- Appendix

Cloud
- Suzaku - (朱雀)
- Senrigan - (千里眼) 


```
