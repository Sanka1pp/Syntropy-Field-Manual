| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Shadowgate-2/WRITEUP.md)** | 🧠 **[Mental Model](../00-Mental-Models/ADCS-ESC3-Enrollment-Agent-Trust.md)** |

# Syntropy Defense Protocol | [54nK4lP3x3]

## 🛡️ Detection Engineering: Shadowgate 2 Artifacts

### 1. Threat Context
The [Shadowgate 2 operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Shadowgate-2/WRITEUP.md) compromised a Windows Server 2019 domain controller at `SG-DC01.shadowgate.local` in the `shadowgate.local` domain and ended with domain Administrator access.

The observable sequence:
* A SQL injection in the login form on `dev.shadowgate.local` returned a session as `mitch.r`, and an uploaded LNK file caused the domain controller to authenticate to an SMB listener.
* `mitch.r` held `ForceChangePassword` over `milo.w`; `milo.w` held `WriteOwner` over `svc_mssql`, which was used to grant `GenericAll` and reset the SQL service account password.
* The `svc_mssql` account executed `xp_dirtree` against an SMB listener, coercing the SQL Server service account `bogdan.r` to authenticate and disclose a NetNTLMv2 hash.
* `bogdan.r` held `GenericAll` over `oscar.m`. The operation cleared `oscar.m` logonHours, reset its password, restored `sam.h` from the Recycle Bin, and read the user flag over WinRM.
* `sam.h` enrolled in the `Shadowgate-EnrollmentAgent` template on `Shadowgate-CA` and used ESC3 on-behalf-of enrollment to obtain a certificate for `Administrator`.
* A chisel reverse SOCKS tunnel carried the ADCS enrollment traffic to the domain controller. The resulting `administrator.pfx` authenticated over an LDAP shell, reset the `Administrator` password, and gave WinRM access to the root flag.

Each step left host, directory-service, certificate, or network telemetry. The chain crossed web, identity, database, PKI, and Windows remote-management boundaries, so detection must cover each one.

**MITRE ATT&CK Mapping**

| Tactic | Technique | ID | Rationale |
|--------|-----------|----|-----------|
| Initial Access | Exploit Public-Facing Application | T1190 | SQL injection in the `dev.shadowgate.local` login form returned a session as `mitch.r`. |
| Credential Access | Adversary-in-the-Middle | T1557 | The uploaded LNK and the MSSQL `xp_dirtree` call forced NTLM authentication to an SMB listener. |
| Privilege Escalation | Account Manipulation | T1098 | `ForceChangePassword`, `WriteOwner`, `GenericAll`, password resets, and replication-right changes altered directory authority. |
| Defense Evasion | Valid Accounts | T1078 | The chain reused `mitch.r`, `milo.w`, `svc_mssql`, `bogdan.r`, `oscar.m`, `sam.h`, and `Administrator` with legitimate credentials. |
| Credential Access | Steal or Forge Authentication Certificates | T1649 | ESC3 enrollment produced an enrollment-agent certificate and an on-behalf-of certificate for `Administrator`. |
| Credential Access | OS Credential Dumping: DCSync | T1003.006 | Granting DS-Replication rights or invoking DRSUAPI replication exposes domain password hashes. |

---

### 2. Endpoint Detection (Sigma): ForceChangePassword Abuse on milo.w
**Logic:** `mitch.r` did not need to know the password for `milo.w` because a `ForceChangePassword` ACE allowed a reset. The abuse appears in Security event 4724 with `mitch.r` as the subject and `milo.w` as the target; an earlier ACL change appears in event 5136 when the security descriptor is modified. Alert on 4724 outside an approved help-desk or tier-1 password-reset group, and retain the 5136 events that show who changed the ACE.

```yaml
title: ForceChangePassword Right Abused to Reset milo.w
id: syntropy-windows-forcechangepassword-milo-w
status: experimental
description: Detects mitch.r resetting milo.w's password after abusing a ForceChangePassword ACE.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4724
        SubjectUserName: 'mitch.r'
        TargetUserName: 'milo.w'
    condition: selection
level: high
tags:
    - attack.privilege_escalation
    - attack.t1098
```

Also alert on event 5136 where the `ntSecurityDescriptor` of a user object changes and the new ACE includes `ForceChangePassword`, then correlate that change with a 4724 reset from the same principal.

---

### 3. Endpoint Detection (Sigma): WriteOwner and GenericAll Changes on svc_mssql
**Logic:** `milo.w` used `WriteOwner` then `GenericAll` to take control of `svc_mssql`. Both actions change the `nTSecurityDescriptor` attribute of the `svc_mssql` user object and appear in Directory Service Changes event 5136. Alert when an ordinary user changes the security descriptor of a service account outside an approved administrative workflow.

```yaml
title: WriteOwner or GenericAll Modification on svc_mssql
id: syntropy-windows-svc-mssql-acl-modification
status: experimental
description: Detects changes to the security descriptor of svc_mssql used to grant WriteOwner or GenericAll.
logsource:
    product: windows
    service: security
detection:
    selection_object:
        EventID: 5136
        ObjectClass: 'user'
        ObjectDN|contains: 'CN=svc_mssql,'
    selection_attribute:
        AttributeLDAPDisplayName:
            - 'nTSecurityDescriptor'
            - 'ntSecurityDescriptor'
    selection_actor:
        SubjectUserName: 'milo.w'
    condition: selection_object and selection_attribute and selection_actor
level: high
tags:
    - attack.privilege_escalation
    - attack.t1098
```

Remove the `SubjectUserName` selection for a broader rule that catches any non-admin principal modifying a service account security descriptor. Review the `AttributeValue` field to distinguish an owner change from a `GenericAll` ACE grant.

---

### 4. Network Detection (Sigma): MSSQL xp_dirtree Outbound SMB Coercion
**Logic:** SQL Server runs `xp_dirtree` inside the `sqlservr.exe` process, so the statement usually does not appear in command-line telemetry. The reliable host signal is the service account opening an outbound SMB connection on port 445 to an unexpected host immediately after an authenticated MSSQL session. In Shadowgate 2, `svc_mssql` used `xp_dirtree` to make the SQL Server service account authenticate to an SMB listener and disclose the `bogdan.r` NetNTLMv2 response.

```yaml
title: SQL Server xp_dirtree Outbound SMB Coercion
id: syntropy-windows-mssql-xp-dirtree-smb
status: experimental
description: Detects sqlservr.exe initiating outbound SMB connections to a non-approved host after xp_dirtree execution.
logsource:
    category: network_connection
    product: windows
detection:
    selection_image:
        Image|endswith: '\sqlservr.exe'
    selection_network:
        Initiated: 'true'
        DestinationPort: 445
    condition: selection_image and selection_network
level: high
tags:
    - attack.credential_access
    - attack.t1557
```

Tune out approved backup and file-share destinations. Capture SQL Server audit events for `xp_dirtree` and `xp_fileexist` to confirm the query, restrict the SQL service account's network egress, and disable `xp_dirtree` where the application does not require it.

---

### 5. Network Detection (Sigma): Chisel Reverse SOCKS Traffic
**Logic:** Chisel uses HTTP or WebSocket transport, and with reverse tunnelling the compromised host initiates the outbound connection while the listener binds `127.0.0.1:1080` on the operator side. On the domain controller the client was copied to `C:\Windows\Temp\chisel.exe` and started with an `R:socks` remote. Alert on the process arguments and on the outbound connection from `chisel.exe`, then correlate with a new listener or proxy configuration on the internal network.

```yaml
title: Chisel Client With Reverse SOCKS Remote
id: syntropy-windows-chisel-client-r-socks
status: experimental
description: 'Detects chisel client execution configured with an R: remote SOCKS listener.'
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith: '\chisel.exe'
    selection_args:
        CommandLine|contains:
            - ' client '
            - ' R:socks'
    condition: selection_image and selection_args
level: critical
tags:
    - attack.command_and_control
    - attack.t1572
```

```yaml
title: Chisel Reverse Tunnel Outbound Connection
id: syntropy-windows-chisel-reverse-tunnel-network
status: experimental
description: Detects chisel.exe initiating an outbound tunnel connection to a remote host.
logsource:
    category: network_connection
    product: windows
detection:
    selection_image:
        Image|endswith: '\chisel.exe'
    selection_network:
        Initiated: 'true'
        DestinationPort:
            - 443
            - 8080
    condition: selection_image and selection_network
level: high
tags:
    - attack.command_and_control
    - attack.t1572
```

The Shadowgate 2 tunnel used port 443, but the `R:socks` argument and the outbound connection from a non-approved binary are the durable signals. Restrict domain controller egress, alert on new executables in `C:\Windows\Temp`, and baseline any approved remote-support tooling.

---

### 6. Endpoint Detection (Sigma): ESC3 Enrollment-Agent Certificate Issuance
**Logic:** The `Shadowgate-EnrollmentAgent` template carried the Certificate Request Agent EKU and allowed `sam.h` to enroll. Event 4887 records certificate issuance; a request where the requester is `sam.h` for an enrollment-agent template, followed by a request for `Administrator` while the requester remains `sam.h`, is ESC3. Alert on both the enrollment-agent certificate and the on-behalf-of certificate, and join the request ID to the certificate authority template audit record when the template name is available.

```yaml
title: ESC3 Enrollment-Agent Certificate Issued and Used On Behalf Of Administrator
id: syntropy-windows-adcs-esc3-enrollment-agent-issued
status: experimental
description: Detects certificate issuance requested by sam.h for the enrollment-agent certificate and for an on-behalf-of Administrator certificate.
logsource:
    product: windows
    service: security
detection:
    selection_event:
        EventID: 4887
    selection_requester:
        Requester|endswith: '\sam.h'
    selection_subject:
        Subject|contains:
            - 'CN=sam.h'
            - 'CN=Administrator'
        SubjectAltName|contains:
            - 'sam.h@shadowgate.local'
            - 'Administrator@shadowgate.local'
    condition: selection_event and selection_requester and selection_subject
level: critical
tags:
    - attack.credential_access
    - attack.t1649
```

Also monitor event 4886 for the request stage and enable audit logging for certificate templates so the `Shadowgate-EnrollmentAgent` template OID or name is attached to the issuance record. A requester and subject that differ on a privileged template is the strongest on-behalf-of signal.

---

### 7. Endpoint Detection (Sigma): DCSync Replication Rights Granted
**Logic:** DCSync depends on `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All`. Granting those rights changes the domain object security descriptor and produces event 5136. The GUIDs in the ACE are the durable indicators; event 4662 with the same GUIDs in `Properties` confirms replication use. Shadowgate 2 did not need DCSync, but the privilege is the escalation that turns the ACL chain into full credential access.

```yaml
title: DCSync Replication Rights Granted on Domain Object
id: syntropy-windows-dcsync-replication-rights-granted
status: experimental
description: Detects a domain object security descriptor change that grants DS-Replication rights used for DCSync.
logsource:
    product: windows
    service: security
detection:
    selection_event:
        EventID: 5136
        ObjectClass: 'domainDNS'
        AttributeLDAPDisplayName: 'nTSecurityDescriptor'
    selection_guid:
        AttributeValue|contains:
            - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
            - '89e95b76-444d-4c62-991a-0facbeda640c'
    condition: selection_event and selection_guid
level: critical
tags:
    - attack.credential_access
    - attack.t1003.006
```

Also alert on event 4662 where `Properties` contains the same replication GUIDs and on DRSUAPI traffic from hosts that are not domain controllers. Restrict replication rights to domain controller computer accounts and approved tier-0 administrators.

---

### 8. Response Playbook
1. **Contain the web and identity path:** Isolate `dev.shadowgate.local` and preserve IIS logs, uploaded LNK files, SMB listener captions, and the SQL Server audit trail. Block the SMB listener destination and the chisel tunnel endpoint at the perimeter.
2. **Reset the compromised accounts:** Treat `mitch.r`, `milo.w`, `svc_mssql`, `bogdan.r`, `oscar.m`, `sam.h`, and `Administrator` as compromised. Remove the `ForceChangePassword`, `WriteOwner`, and `GenericAll` grants, clear any unauthorized `logonHours` changes, and audit the Recycle Bin for restored objects.
3. **Revoke certificates and fix ADCS:** Revoke certificates issued through `Shadowgate-EnrollmentAgent` and any on-behalf-of certificates for privileged accounts. Disable the template or remove enrollment rights, require manager approval and authorized signatures, and audit `ManageCA` and `ManageCertificates` on `Shadowgate-CA`.
4. **Remove the tunnel and coercion path:** Delete `C:\Windows\Temp\chisel.exe`, terminate the client process, restrict outbound SMB from the SQL Server service account, disable `xp_dirtree` if it is not required, and block unauthorized egress from the domain controller.
5. **Fix the initial access:** Parameterize the login query, validate upload content instead of trusting the filename or extension, and remove executable shortcut handling from the upload workflow.
6. **Hunt for related activity:** Review event 5136 for security descriptor changes, event 4724 for delegated password resets, event 4886 and 4887 for certificate issuance, event 4662 for replication rights use, and network telemetry for `sqlservr.exe` and `chisel.exe` connections. If replication rights were exercised, reset the `krbtgt` password twice and review all domain credentials.

---
*Syntropy Security Field Manual*
