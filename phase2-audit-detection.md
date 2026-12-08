# Phase 2: Audit & Detection with Wazuh

**Author / Analyst:** Wamba José
**Lab:** `active-directory-home-lab` (Phase 1 = build AD, Phase 2 = detect activity on it)
**Date:** December 2026

---

## 1. Why this phase exists

After I published Phase 1 (an Active Directory domain with least-privilege departmental shares), a security analyst pointed out on LinkedIn that **many of the useful domain controller events are not logged by default**. For example, Sarah's "Access is denied" on a share should produce **Event 5145**, and adding someone to a group should produce **Event 4728**.

This phase checks that claim against my own lab, fixes the gaps, and proves the events reach a SIEM (Wazuh) and turn into alerts.

**Result:** the claim was right. I also found a second gap he didn't mention: **the Wazuh agent drops Event 5145 by default**, so turning on auditing alone isn't enough.

---

## 2. Lab topology

| Host | Role | IP | Network |
|---|---|---|---|
| WIN-QKUAI1EK6KK (WinServ2025) | Domain controller, `corp.lab`, file shares, Wazuh agent `DC01` | 192.168.56.10 | Internal Network `northstar-lab` (+ NAT for updates) |
| CLIENT1 (Windows 10) | Employee workstation, source of test activity | 192.168.56.20 | `northstar-lab` only (no internet) |
| Wazuh-Server (Ubuntu 24.04) | Wazuh 4.14 all-in-one (manager, indexer, dashboard) | 192.168.56.30 | `northstar-lab` (+ temporary NAT for install) |

Departmental groups are **global** security groups: `GG_Accounting_Users`, `GG_HR_Users`, `GG_IT_Users`, `GG_Marketing_Users`. Test users: `sarah.lee` (HR) and `john.carter` (Accounting).

---

## 3. Gap 1: Auditing was off on the DC

### Before
`auditpol` on the DC showed:

| Subcategory | Default setting |
|---|---|
| File Share | **No Auditing** |
| Detailed File Share | **No Auditing** |
| Security Group Management | Success |
| User Account Management | Success |
| Logon | Success and Failure |

So group changes (4728) were already logged by default on a DC, but **share access (5140/5145) was not logged at all**.

📸 `screenshotsphase2/01-current-state.png`

### Fix (GPO: Default Domain Controllers Policy)
1. *Security Options* → **Audit: Force audit policy subcategory settings to override audit policy category settings = Enabled**
2. *Advanced Audit Policy Configuration*:
   - Object Access → **Detailed File Share = Failure** (Event 5145)
   - Object Access → **File Share = Success** (Event 5140)
   - Account Management → **Security Group Management = Success and Failure** (4728/4732/4756)
   - Account Management → **User Account Management = Success and Failure** (4720, 4740…)
   - Logon/Logoff → **Logon = Success and Failure** (4624/4625), **Account Lockout = Success** (4740)

**Why also set the ones that were already on:** once a GPO configures *any* advanced audit subcategory, subcategories left unconfigured in it can stop being audited. Setting them explicitly keeps 4625 and 4728 working.

**Why Detailed File Share = Failure only:** on Success, it logs every file access check, including every SYSVOL/NETLOGON read by computers. That floods the SIEM.

📸 `screenshots/phase2/02-force-subcategory.png`, `03-object-access-audit.png`, `04-account-management-audit.png`, `05-logon-audit.png`, `06-auditpol-after.png`

---

## 4. Testing the events on Windows

### Share-level vs NTFS-level denial
Microsoft documents that **a 5145 failure is generated only when access is denied at the share level**. A denial at the NTFS level produces no 5145.

I checked both layers on the HR and Accounting shares:
- **Share permissions:** only `Domain Admins` + the department group (e.g. `GG_Accounting_Users`)
- **NTFS:** SYSTEM, Administrators + the department group

So Sarah is blocked at the **share** level, and 5145 should fire.

📸 `07-hr-share-vs-ntfs.png`, `07b-accounting-share-access.png`

### Lessons learned while testing
1. **Testing from the DC against itself gives false positives.** `net use \\192.168.56.10\Accounting` run *on* the DC "succeeded" for Sarah, because of loopback/session reuse. Access tests must come from a **separate client**. 📸 `08d-sarah-membership-check.png`
2. **`net use … completed successfully` does not prove access.** The connection is accepted, but the share permission check happens when the user tries to *read* (`dir`), and that's when Access is denied and 5145 appear.

### Results (from CLIENT1, 192.168.56.20)

| Test | Windows event | Key fields |
|---|---|---|
| Sarah runs `dir \\192.168.56.10\Accounting` | **5145, Audit Failure** | Account `sarah.lee`, Source `192.168.56.20`, Share `\\*\Accounting`, Access `ReadAttributes (0x80)`, Result **Not granted** |
| Administrator adds/removes `john.carter` in `GG_HR_Users` | **4728 / 4729** | Subject `CORP\Administrator`, Member John Carter, Group `GG_HR_Users` |
| Sarah types a wrong password | **4625** | Logon Type 3 (network) |

📸 `08-sarah-access-denied.png`, `09-event-5145-failure.png`, `10-event-4728-4729.png`

### Noise observed
**5140** events from the DC's own computer account (`WIN-QKUAI1EK6KK$`) reading `IPC$` and `SYSVOL` appear constantly (Group Policy refresh). Detections should **exclude accounts ending in `$`** and these shares.

📸 `09b-event-5140-noise-sysvol.png`

---

## 5. Gap 2: The Wazuh agent drops 5145 by default

After installing the agent on the DC, the default `ossec.conf` contained:

```xml
<query>Event/System[EventID != 5145 and EventID != 5156 and EventID != 5447 and ...
```

So **even with auditing enabled, every 5145 was filtered out on the endpoint** and never reached Wazuh. The default exists to prevent log flooding, which is another reason to audit Detailed File Share on **Failure only**.

### Fix
```powershell
$f = "C:\Program Files (x86)\ossec-agent\ossec.conf"
Copy-Item $f "$f.bak"
(Get-Content $f) -replace 'EventID != 5145 and ','' | Set-Content $f
Restart-Service WazuhSvc
```

📸 `21-agent-filter-5145-before.png`, `22-agent-filter-5145-after.png`

---

## 6. Custom detection rules (`local_rules.xml`)

```xml
<group name="windows,ad_lab,">
  <!-- Share access denied (5145 Audit Failure) -->
  <rule id="100100" level="5">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^5145$</field>
    <field name="win.system.keywords">^0x8010000000000000$</field>
    <description>Share access denied: $(win.eventdata.subjectUserName) -> $(win.eventdata.shareName)</description>
    <mitre><id>T1135</id></mitre>
  </rule>

  <!-- 5 denials from the same account within 60 s -->
  <rule id="100101" level="10" frequency="5" timeframe="60">
    <if_matched_sid>100100</if_matched_sid>
    <same_field>win.eventdata.subjectUserName</same_field>
    <description>Multiple share denials from one account (possible share enumeration)</description>
    <mitre><id>T1135</id></mitre>
  </rule>

  <!-- Member added to a security group (global / domain local / universal) -->
  <rule id="100102" level="10">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4728$|^4732$|^4756$</field>
    <description>User added to security group $(win.eventdata.targetUserName)</description>
    <mitre><id>T1098</id></mitre>
  </rule>
</group>
```

- `0x8010000000000000` is the Windows keyword for **Audit Failure**.
- Rule 100102 covers all three group scopes: 4728 (global, used in this lab), 4732 (domain local, e.g. with AGDLP), 4756 (universal).
- After saving, the rule count went from 4,519 to 4,522.

📸 `23-custom-rules.png`

---

## 7. Results in Wazuh

| Rule | Level | MITRE | Triggered by | Fired |
|---|---|---|---|---|
| 100100 | 5 | T1135 Network Share Discovery | Sarah's denied `dir` on Accounting | ✅ |
| 100101 | 10 | T1135 | 7 denials in under a minute | ✅ |
| 100102 | 10 | T1098 Account Manipulation | john.carter added to GG_HR_Users | ✅ |

Alert detail for 100100 (Wazuh):
- `data.win.eventdata.subjectUserName`: **sarah.lee**
- `data.win.eventdata.ipAddress`: **192.168.56.20**
- `data.win.eventdata.shareName`: `\\*\Accounting` (shown as `\\\\*\\Accounting` because Wazuh stores events as JSON, where `\` is escaped)
- `data.win.eventdata.accessReason`: `%%4423: %%1805` (**Not granted**)

📸 `24-wazuh-custom-alerts.png`, `24e-alert-100100-details.png`, `26-alerts-dashboard-14.png`, `26-alerts-100101-100102.png`

---

## 8. Other issues found and fixed along the way

| Issue | Impact | Fix |
|---|---|---|
| DC clock on the wrong time zone, no external time source | Dashboard "Last 24 hours" hid recent alerts (they looked like they were in the future) | DC/PDC emulator synced to `time.windows.com` with `w32tm`, time zone corrected, browser restarted |
| Wazuh services "inactive" | Wazuh had never been installed on this VM; `systemctl is-active` reports *inactive* even for services that don't exist | Fresh Wazuh 4.14 all-in-one install |
| Wazuh VM network "DOWN / NO-CARRIER" | No connectivity to the DC | VirtualBox "Virtual Cable Connected" was unticked |
| CPU soft lockups on the Wazuh VM | Slow API, dashboard timeouts | Raised the VM to 4 vCPUs, shut down unused VMs |

---

## 9. Key takeaways

1. **Default Windows auditing on a DC misses share access entirely.** Group membership changes are logged by default; 5140/5145 are not.
2. **Turning on auditing is not the end of the pipeline.** The Wazuh agent's default filter silently drops 5145. Always verify end to end: event on Windows → agent → manager → alert.
3. **5145 only covers share-level denials.** If shares are open to Everyone and NTFS does the blocking, you need File System auditing + SACLs (Event 4656), which Wazuh's default config also filters.
4. **Test from a real client, and test reads, not just connections.**
5. **Time sync is a detection dependency.** A wrong clock on the DC made valid alerts invisible.

---

## 10. Next steps
- Add a SACL-based NTFS detection (4656/4663) for comparison with share-level 5145
- Exclude computer-account noise (`$` accounts, IPC$/SYSVOL) from share rules
- Phase 3: attack the domain from Kali (AS-REP roasting, Kerberoasting, BloodHound) and validate detections in the same Wazuh setup
