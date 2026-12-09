# Active Directory Home Lab — corp.lab

**Author:** Wamba José
**Role I'm building toward:** SOC Analyst / Blue Team
**Tools:** VirtualBox · Windows Server 2025 · Windows 10 · PowerShell · Active Directory · DNS · SMB/NTFS permissions

---

## Why I built this

As a SOC analyst, I'll spend a lot of time reading logs about logons, group changes and file access in Active Directory environments. I didn't want to just *read* about how AD works. I wanted to build one myself, break it, fix it, and understand why things behave the way they do.

The goal of this lab was simple:

> Build a small company domain, organize it like a real business, create employees in four departments, and make sure each department can only open its **own** shared folder.

It took me longer than I expected. More on that in the troubleshooting section, which is honestly where I learned the most.

---

## What I built

```mermaid
flowchart LR
    subgraph LAB["Isolated VirtualBox network: northstar-lab (192.168.56.0/24)"]
        DC["WIN-QKUAI1EK6KK<br/>Windows Server 2025<br/>Domain Controller + DNS<br/>192.168.56.10"]
        CL["CLIENT01<br/>Windows 10<br/>192.168.56.20"]
    end
    CL -- "DNS + SMB" --> DC
    DC -. "NAT adapter (temporary)<br/>DNS forwarder for internet lookups" .-> NET((Internet))
```

| Item | Value |
|---|---|
| Domain | `corp.lab` (NetBIOS: `CORP`) |
| Domain controller | `WIN-QKUAI1EK6KK` — Windows Server 2025 Standard (Evaluation) |
| DC IP | `192.168.56.10/24`, no gateway on the lab network |
| Client | `CLIENT01` — Windows 10, `192.168.56.20/24` |
| Lab network | VirtualBox **Internal Network** `northstar-lab` (fully isolated) |

> The original lab guide used `corp.northstar.test` and a DC named `DC01`. My server was already promoted to `corp.lab` from an earlier lab, so I kept that domain and server name instead of rebuilding. Renaming a domain controller is risky, and the skills are the same either way.

---

## Directory design

I followed a simple rule: **OUs are for organizing and managing, groups are for permissions.**

Here's how it looks in Active Directory Users and Computers:

![OU structure in ADUC](04b-aduc-ou-tree.png)

Everything sits under one parent OU called **Northstar** (the fictional company). Inside it there's one OU per department, plus Workstations, Privileged and Disabled Users, which I created now so the structure is ready when the lab grows. The four security groups live directly under Northstar.

| Employee | Username | OU | Security group |
|---|---|---|---|
| John Carter | `john.carter` | Accounting | `GG_Accounting_Users` |
| Sarah Lee | `sarah.lee` | HR | `GG_HR_Users` |
| Mike Brown | `mike.brown` | IT | `GG_IT_Users` |
| Jessica Green | `jessica.green` | Marketing | `GG_Marketing_Users` |

The `GG_` prefix stands for *Global Group*. It's a naming convention that makes it obvious, at a glance, what a group is for.

---

## How I built it

### 1. Network and DNS
The DC already had its static IP (`192.168.56.10`) and pointed DNS to itself. I added a temporary NAT adapter so the server could reach the internet. That broke name resolution until I configured a **DNS forwarder**, so the DC answers `corp.lab` lookups itself and forwards everything else.

```powershell
Set-DnsClient -InterfaceAlias "Ethernet 2" -RegisterThisConnectionsAddress $false
Set-DnsClientServerAddress -InterfaceAlias "Ethernet 2" -ServerAddresses 127.0.0.1
Add-DnsServerForwarder -IPAddress 10.0.3.2
Resolve-DnsName bing.com
```

### 2. OUs
```powershell
$root = "DC=corp,DC=lab"
$base = "OU=Northstar,$root"
New-ADOrganizationalUnit -Name "Northstar" -Path $root
"Accounting","HR","IT","Marketing","Workstations","Privileged","Disabled Users" |
  ForEach-Object { New-ADOrganizationalUnit -Name $_ -Path $base }
```

### 3. Security groups
```powershell
"Accounting","HR","IT","Marketing" |
  ForEach-Object { New-ADGroup -Name "GG_${_}_Users" -GroupScope Global -GroupCategory Security -Path $base }
```

### 4. Users
The script asks for a password instead of storing one in the code. (The lab password is not in this repo.)
```powershell
$pw = Read-Host "Temporary lab password" -AsSecureString
$staff = @(@("John Carter","john.carter","Accounting"),
           @("Sarah Lee","sarah.lee","HR"),
           @("Mike Brown","mike.brown","IT"),
           @("Jessica Green","jessica.green","Marketing"))
foreach ($s in $staff) {
  New-ADUser -Name $s[0] -SamAccountName $s[1] -UserPrincipalName "$($s[1])@corp.lab" `
    -Path "OU=$($s[2]),$base" -AccountPassword $pw -Enabled $true -ChangePasswordAtLogon $true
  Add-ADGroupMember -Identity "GG_$($s[2])_Users" -Members $s[1]
}
```

### 5. Department shares — two layers of protection
I used **share permissions** as the outer gate and **NTFS permissions** as the fine-grained control. I removed inherited permissions so that broad groups like `Users` or `Everyone` can't sneak in.

```powershell
foreach ($d in "Accounting","HR","IT","Marketing") {
  $p = "C:\LabShares\$d"
  New-Item -ItemType Directory -Path $p -Force | Out-Null
  Set-Content "$p\welcome.txt" "This is the $d share"
  New-SmbShare -Name $d -Path $p -ChangeAccess "CORP\GG_${d}_Users" -FullAccess "CORP\Domain Admins"
  icacls $p /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "CORP\GG_${d}_Users:(OI)(CI)M"
}
```

Result for the Accounting folder:

| Layer | Who | Access |
|---|---|---|
| Share | `CORP\Domain Admins` | Full |
| Share | `CORP\GG_Accounting_Users` | Change |
| NTFS | `NT AUTHORITY\SYSTEM` | Full |
| NTFS | `BUILTIN\Administrators` | Full |
| NTFS | `CORP\GG_Accounting_Users` | Modify |

No `Everyone`, no `Users`, no `Authenticated Users`. That's least privilege in practice.

---

## Testing: does it actually work?

I tested access over SMB to `\\192.168.56.10` using each employee's domain credentials:

```powershell
net use \\192.168.56.10\Accounting /user:CORP\john.carter
type \\192.168.56.10\Accounting\welcome.txt
net use * /delete /y
```

| User | Department | Share tried | Expected | Result |
|---|---|---|---|---|
| john.carter | Accounting | Accounting | Allowed | ✅ Read the file |
| sarah.lee | HR | Accounting | Denied | ✅ **Access is denied** |
| sarah.lee | HR | HR | Allowed | ✅ Read the file |

**No unintended cross-department access.** 🎯

One interesting thing I noticed: when Sarah ran `net use` to the Accounting share, the *connection* reported success, but as soon as she tried to read a file she got **Access is denied**. The NTFS layer did its job. Lesson: always test **real file access**, not just whether a connection opens.

---

## Troubleshooting — the honest part

This is the section I'm most proud of, because nothing went perfectly the first time.

**1. The internet broke after I "fixed" DNS.**
Pointing the DC's internet adapter to itself (`127.0.0.1`) made sense for AD, but suddenly nothing outside the lab resolved (`DNS server failure`). Adding a DNS forwarder to the NAT gateway fixed it.
*Lesson:* a DC should be its own DNS server, but it needs a forwarder to reach the outside world.

**2. Two commands glued into one.**
Pasting commands into the VM sometimes merged two lines into one, and **neither** ran. I learned to paste one command at a time and to read the line before pressing Enter.

**3. "The request is not supported" when joining the domain.**
The domain join reached the DC and accepted my password, then failed. The root cause was that the client was **Windows 10 Home**, which cannot join a domain. I tried upgrading to Pro with Microsoft's generic key, but activation was blocked (`0x803fa067`), and an offline attempt stalled.
*Lesson:* always check the edition first with `(Get-CimInstance Win32_OperatingSystem).Caption`. It would have saved me hours.

**4. A cloned VM that remembered its past.**
My client was cloned from an older DFIR lab VM. Even with new MAC addresses, Windows kept the **old static IPs and gateway** (`10.0.30.20`, `192.168.160.150`). The adapter ended up with two IP addresses, and internet access failed until I reset each adapter.
*Lesson:* after cloning, always run `ipconfig /all` and clean up old network settings.

**5. One digit.**
I typed the DNS server as `192.168.52.10` instead of `192.168.56.10`, three times. Name lookups timed out each time. Small typo, big impact. Now I always verify with `Get-DnsClientServerAddress`.

**6. Running commands on the wrong machine.**
With three Windows VMs that look almost the same, I sometimes ran commands on the wrong one. `New-SmbShare` on the workgroup client failed with *"No mapping between account names and security IDs"*, because that machine didn't know what `CORP\` was. I learned to check the window title and the prompt (`C:\Users\Administrator>` on the server, `C:\Windows\system32>` on the client) before typing anything.

---

## Screenshots

| # | File | What it shows |
|---|---|---|
| 01 | `01-virtualbox-vms-overview.png` | Lab VMs in VirtualBox |
| 02 | `02-network-internal-adapter.png` | Isolated internal network |
| 03a | `03a-dc01-existing-state.png` | DC name, domain and IP |
| 03b | `03b-dns-forwarder-configured.png` | DNS failure → forwarder fix |
| 04 | `04-ou-structure-powershell.png` | OUs created |
| 04b | `04b-aduc-ou-tree.png` | OU tree and groups in ADUC |
| 05 | `05-security-groups.png` | The four GG_ groups |
| 06 | `06-users-created.png` | The four employees |
| 06b | `06b-group-memberships.png` | Each user in their group |
| 07d | `07d-client-ping-dc.png` | Client reaching the DC |
| 07f | `07f-activation-page-home.png` | Windows 10 Home: why the domain join failed |
| 08 | `08-shares-and-acls-create.png` | Shares and ACLs applied |
| 08c | `08c-share-access-accounting.png` | Share permissions |
| 08d | `08d-ntfs-acl-accounting.png` | NTFS permissions |
| 09 | `09-john-access-test-from-dc.png` | John: access granted |
| 09b | `09b-sarah-access-denied.png` | Sarah: access denied |
| 09c | `09c-sarah-hr-access-granted.png` | Sarah: her own share works |

---

## What I'd do next

- **Join a domain-ready client.** Build a Windows 11 Enterprise Evaluation VM, join it to `corp.lab`, move it into the `Workstations` OU, and log in interactively as `CORP\john.carter`.
- **Watch it from the SOC side.** Send the DC's Security logs to my Wazuh server and look for event **4624/4625** (logons), **4728/4732** (group membership changes) and **5140/5145** (share access). Sarah's denied attempt should show up there.
- **Add Group Policy.** For example, a password policy and an account lockout policy, then test them.

---

## What this lab taught me

- How a domain controller, DNS and clients depend on each other, and how quickly things break when DNS is wrong.
- Why we give permissions to **groups**, not to individual users.
- How share and NTFS permissions work together, and why removing inheritance matters.
- That checking the basics first (edition, IP, DNS, which machine I'm on) saves a lot of time.
- That troubleshooting is part of the job. Every error here taught me something I'll use as an analyst.

---
---

## Phase 2: Audit & Detection (Wazuh)

After Phase 1, I checked whether the domain controller actually logs the activity it controls. It didn't. File-share access (Events 5140/5145) was not audited by default, and the Wazuh agent filters out 5145 even after auditing is turned on.

- Enabled advanced audit policy on the DC with a GPO (File Share, Detailed File Share, Security Group Management, Logon)
- Removed 5145 from the Wazuh agent's default event filter
- Wrote 3 custom Wazuh rules: share access denied (T1135), share enumeration (T1135), group membership change (T1098)
- Tested from a separate client, which caught a loopback false positive along the way

➡️ **Full write-up:** [docs/phase2-audit-detection.md](docs/phase2-audit-detection.md)

📸 Screenshots:
- [`screenshotsphase2/`](screenshotsphase2/): audit policy fix and Windows events (5145, 4728)
- [`screenshotdetectionphase/`](screenshotdetectionphase/): Wazuh install, agent, filter fix, custom rules and alerts
- 
*Built and documented by Wamba José — December 2026.*
