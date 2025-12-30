# ID865--Multi-stage-incident-involving-Execution-Lateral-movement-on-multiple-endpoints

## Report Title: Multi-stage incident involving Execution & Command and control including Ransomware on multiple endpoints.
## Date of Report: 08-12-2025
## Reported By: Olaitan Ajibola (SOC-68)
## Severity Level: High


## **Summary of Findings**

On Dec 8, 2025, there was a simulated attack originating from a PC named "kali" (IP 146.70.179.37 (China)) using the SOC administrator account on DESKTOP-1, followed by extensive post-exploitation activities that demonstrated full control of the host.

The attacker conducted discovery using WMIC and other system commands, then created multiple suspicious services (TestSvc*) configured to launch cmd.exe on startup. A PowerShell script ("Simulate-PostExploitationActivity.ps1") downloaded and deployed wuservice.exe as a fake "Windows Update Service" (via scheduled task and WinDefenderUpdate service) and silently installed ConnectWise.exe in C:\ProgramData, hiding it from Programs and Features via registry changes establishing persistence and backdoor access.

The attacker enabled WDigest (UseLogonCredential=1) to cache cleartext passwords in memory for potential dumping, created a local admin account "TempUser" with a never-expire password, and performed an nslookup to ABC123DEF456[.]malicious-domain[.]com (success unclear from artefacts).

Finally, the actor conducted cleanup by deleting the scheduled task, some TestSvc services, the TempUser account, the ConnectWise uninstall registry key, and related services—though full file deletion requires verification via file events.

**Investigation Timeline (UTC)**

**12:06:12 - 12:06:28 AM**: WMIC.exe "computer system get domain" executed and other multiple explorations and wmic 
**12:14:11 - 12:22:18 AM**: Additional WMIC process executions.
**12:14:26 AM**: Registry modification: SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce.

**12:17:08 AM**: services.exe modifies C:\Windows\System32\cmd.exe (TestSvc508559949 configured to launch cmd.exe).

12:19:52 AM: services.exe modifies C:\Windows\System32\cmd.exe (TestSvc610859194 configured to launch cmd.exe).

12:22:38 AM: services.exe modifies C:\Windows\System32\cmd.exe (TestSvc46692119 configured to launch cmd.exe).

12:23:53 AM: WDigest configuration changed using command reg.exe: HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 1 /f (this ensures cleartext passwords enabled in memory).

12:23:58 - 12:24:00 AM: System discovery explorations activities.

12:24:10 AM: Wuservice.exe  using powershell

12:24:12 AM: wuservice.exe creates WinDefenderUpdate service (auto-start).

12:24:20 AM: WMIC.exe "/node: DESKTOP-1 process list brief".

12:25:11 AM: ConnectWise.exe silently installed via cmd.exe in C:\ProgramData.

12:25:14 AM: ConnectWise.exe hidden from Programs & Features (registry: SystemComponent=1).

12:25:17 AM - 12:25:23 AM: TempUser account was created, added to local admin group and set password to never expire

12:25:29 AM: nslookup to [ABC123DEF456.malicious-domain.com](http://abc123def456.malicious-domain.com/) using powershell

12:27:21 AM: services.exe modifies C:\Windows\System32\cmd.exe (TestSvc1708236971 configured to launch cmd.exe).

12:31:28 AM: netsh.exe "advfirewall show allprofiles".

12:31:53 AM: services.exe modifies C:\Windows\System32\cmd.exe (TestSvc616865553 configured to launch cmd.exe).

12:31:55 AM: sc.exe deletes TestSvc616865553.

12:32:20 AM: Scheduled task "Windows Update Service" deleted; WinDefenderUpdate service deleted; TempUser deleted; ConnectWise uninstall registry key deleted (hiding persistence).

**Who, What, When, Where, Why, How**

WHO: The “Soc-Administrator” account was compromised, and the attacker used the “Kali workstation” to log in remotely to “DESKTOP-1” using the compromised account to perform the exploit. 

What: Exploitation using discovery, persistence by using services, scheduled tasks/backdoor, credential access, and cleanup 

**When:** Dec 8 11:51 PM - Dec 9 12:32 AM

**Where:** DESKTOP-1 (domain-joined workstation)

**Why:** Simulated attack demonstrating different techniques of compromise 

How:

Used RDP admin for  access 

Exploration and discovery using PowerShell and WMIC.exe

services/schedule persistence 

Wdigest enablement  to view password as plaintext

Backdoor/C2 (connectwise.exe)

Cleanup by deleting files created

**MITRE ATT&CK Techniques:**

- **T1078**: Valid Accounts (Soc-Administrator)
- **T1082**: System Information Discovery (WMIC, netsh)
- **T1053.005**: Scheduled Task/Job (wuservice.exe saved as Windows Update Service)
- **T1543.003**: Create or Modify System Process (TestSvc* to launch as cmd.exe)
- **T1555.005**: WDigest Credential Caching
- **T1136.001**: Local Account Creation (TempUser admin)
- **T1070.004**: File Deletion (cleanup)
- **T1564.004**: Hide Artefacts (registry key deletion)

**Impact Assessment:**

There was full admin control of Desktop-1, which was used to enable WDigest, and this creates a high risk of credential theft from LSASS memory. Multiple persistent additions make the whole DC susceptible to more threats.

**Recommendations / Next Steps:**

Revoke all soc administrator sessions, reset passwords and add MFA

Audit all accounts to ensure only needed privileges are given.

Block all IOC hashes in the Attachments/Evidence section.

Block IPs if applicable (146[.]70[.]179[.]37)

**Attachments / Evidence:**

connect wise  C:\ProgramData

wuservice.exe C:\Users\SOC-Administrator\AppData\Local\Temp\     SHA256: 8731180faab83d3535d50d8cae50845219dbe3719c8a5d192cd8a76b7b845ac9

TestSvc508559949 7a2515fb836855ea0d462efd41149c0e560a3e2cd2c5aad12ede2a0d30ca27d0

TestSvc616865553 7a2515fb836855ea0d462efd41149c0e560a3e2cd2c5aad12ede2a0d30ca27d0

TestSvc46692119 7a2515fb836855ea0d462efd41149c0e560a3e2cd2c5aad12ede2a0d30ca27d0

TestSvc1708236971 7a2515fb836855ea0d462efd41149c0e560a3e2cd2c5aad12ede2a0d30ca27d0

services.exe 

SHA256: b0b36bff7ae4057f687d839cd4b3d81159ab646f1ee1b22106a927e93decbb61

setup.exe  61d0556ec155e38ea5adf1875b9c27104eb308860501d056ba729e20b35992c1

Evidences
<img width="1417" height="699" alt="image (4)" src="https://github.com/user-attachments/assets/6d6aabc5-06f3-4554-acf6-aeb70383997c" />

<img width="1587" height="803" alt="image (3)" src="https://github.com/user-attachments/assets/1e5bf33b-fa0a-4c93-87a8-308ce54f1dd4" />



KQl Used to Scope other devices for IOC

DeviceProcessEvents
| where Timestamp > ago(30d)

//| where  InitiatingProcessFileName == "services.exe" and FileName == "cmd.exe”
| where FileName contains "wmic.exe"
| where InitiatingProcessAccountName contains "soc-administrator"
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessAccountSid
| order by Timestamp desc

DeviceFileEvents
|where SHA256 has_any ("61d0556ec155e38ea5adf1875b9c27104eb308860501d056ba729e20b35992c1","7a2515fb836855ea0d462efd41149c0e560a3e2cd2c5aad12ede2a0d30ca27d0")

## Report Status:

Open

 **Reviewed By:**
