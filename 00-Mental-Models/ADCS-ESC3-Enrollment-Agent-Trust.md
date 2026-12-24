# *ADCS-ESC3-Enrollment-Agent-Trust*

## Mental Model

The attack uses an Active Directory Certificate Request (ACR) agent named `Shadowgate-EnrollmentAgent`. The CA is `Shadowgate-CA` (commonName=Shadowgate-CA). The template `Shadowgate-EnrollmentAgent` enables ESC3 escalation from a non-administrator principal (`sam.h`) on behalf of the local Administrator. The certificate request is issued via `certipy-ad req` through a proxy chain that routes LDAP over a reverse SOCKS tunnel (port 1080 → attacker 127.0.0.1:1080), using `-dynamic-endpoint` and `-on-behalf-of SHADOWGATE\Administrator`. The resulting enrollment-agent certificate (`administrator.pfx`) authenticates as `Administrator@shadowgate.local` over WinRM, granting full domain admin access and revealing the root flag stored in `root.txt`.

## Credential Chain (by username only)

| Step | Username | Password / Flag |
|---|---|---|
| B1 | mitch.r | snitch1993 |
| B2 | milo.w | Shadowgate2!2026 |
| B3 | svc_mssql | Shadowgate2!2026 |
| B4 | bogdan.r | bogdan0126 |
| B5 | oscar.m | Shadowgate2!2026 |
| B6 | sam.h | Shadowgate2!2026 |
| B7 | Administrator | Shadowgate2!2026 |

> *password reset to `<RESET_PASSWORD>`* — every password was reset to the same placeholder value before use; final values are redacted.

## Key Techniques

- **ForceChangePassword** right on `milo.w` (B2) — grants password-reset rights.
- **WriteOwner + GenericAll** on `svc_mssql` (B3) — elevates the SQL service account.
- **MSSQL `xp_dirtree` coercion** (B4) — forces an outbound SMB connection to the attacker host.
- **Certificate Request Agent EKU** (`Shadowgate-EnrollmentAgent`, template `Shadowgate-EnrollmentAgent`) — enables ESC3 escalation.
- **Reverse SOCKS tunnel** (chisel server on port 1080) to bypass firewall blocks on port 443.

## Escalation Path

```
mitch.r (snitch1993)
   └─ ForceChangePassword → milo.w
        └─ WriteOwner + GenericAll → svc_mssql
              └─ xp_dirtree coercion → bogdan.r
                    └─ hashcat crack → bogdan.r password
                          └─ BloodHound edge: bogdan.r → oscar.m (genericAll)
                                └─ Clear logonHours (WinRM)
                                    └─ Restore sam.h, reset sam.h
                                          └─ ESC3 enroll as Administrator (on-behalf-of)
                                                └─ Administrator WinRM → root.txt (flag)
```

## MITRE ATT&CK Mapping

- T1190 – Ingress Tool Transfer (SQL injection, LNK upload)
- T1557 – Credential Access (Responder NTLMv2 capture)
- T1098 – Account Manipulation (ForceChangePassword ACL)
- T1078 – Valid Accounts (milo.w, svc_mssql misuse)
- T1558.003 – Kerberoasting-style ESC3 enrollment (cert with Certificate Request Agent EKU to non-admin)
- T1649 – Steal/Forge Auth Certificates (enrollment-agent template usage)
- T1003.006 – Data Exfiltration / SMB Outbound (MSSQL xp_dirtree outbound SMB)
- T1572 – Reverse SOCKS Tunnel (chisel reverse SOCKS 1080→443)
- T1003.006 (DCSync) — monitor replication events

## Image Evidence

- `10_Bloodhound_mitchr_outbound_controls-branded.png` – mitch.r outbound controls
- `11_BH_milo_writeowner_sqlsvc-branded.png` – milo.w WriteOwner on svc_mssql
- `12_nxc_mitchr_auth_success-branded.png` – nxc SMB auth success for mitch.r
- `13_bloodyad_milo_password_changed-branded.png` – password change via bloodyad
- `14_bloodyad_milo_owner_svc_mssql.png` – set owner svc_mssql milo.w
- `15_bloodyad_milo_genericall_svc_mssql.png` – add genericAll svc_mssql milo.w
- `16_bloodyad_svc_mssql_password_changed.png` – set password svc_mssql
- `17_mssql_xp_dirtree_capture_bogdan-branded.png` – xp_dirtree SMB coercion
- `18_hashcat_crack_bogdan-branded.png` – hashcat cracking bogdan.r NTLMv2
- `25_chisel_stage_target-branded.png` – chisel staging via WinRM
- `26_chisel_reverse_socks_1080-branded.png` – reverse SOCKS listener
- `27_certipy_find_esc3_enrollment_agent-branded.png` – certipy find ESC3 template
- `28_certipy_esc3_enroll_agent_cert-branded.png` – certipy req enrollment-agent cert
- `29_certipy_on_behalf_of_administrator-branded.png` – on-behalf-of Administrator request

## Defensive Takeaways

| Technique | MITRE ID | Detection approach |
|---|---|---|
| SQL injection on public portal | T1190 | WAF rules for common payloads; parameterised queries; input length limits |
| Responder NTLMv2 capture | T1557 | Monitor inbound SMB connections from unknown hosts; disable LLMNR/NBT-NS where possible |
| ForceChangePassword ACL right | T1098 | Alert when ForceChangePassword assigned via ADACE; review privileged writes |
| Valid account misuse (milo.w, svc_mssql) | T1078 | Audit account logons; enforce least-privilege on SQL Server accounts |
| ESC3 enrollment-agent cert issuance | T1558.003 | Flag issuance of certificates with the Certificate Request Agent EKU to non-admin principals |
| Steal or forge authentication certificates | T1649 | Alert on enrollment-agent template usage; monitor certipy-ad req activity |
| MSSQL xp_dirtree outbound SMB | T1003.006 | Sysmon Event 3 alerts for sqlservr.exe outbound SMB to unfamiliar IPs; network segmentation |
| Chisel reverse SOCKS tunnel | T1572 | Detect outbound connections from uncommon binaries (chisel.exe) to external ports 443/1080; application whitelisting |
| DCSync (if pursued) | T1003.006 | Monitor replication-related events (4662, 4663) and DRSUAPI calls |
