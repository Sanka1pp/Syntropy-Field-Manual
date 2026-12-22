| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/DarkHaven-VDI/WRITEUP.md)** | 🧠 **[Mental Model](../00-Mental-Models/The-Permitted-Exception.md)** |

# Syntropy Defense Protocol | [54nK4lP3x3]

## 🛡️ Detection Engineering: DarkHaven VDI Artifacts

### 1. Threat Context
The [DarkHaven VDI Operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/DarkHaven-VDI/WRITEUP.md) began against a Windows VDI desktop at `10.1.57.119` (`EC2AMAZ-0536LUM`). The user landed over RDP as `vdiuser` inside an HTA kiosk. Local drive redirection was blocked and RDS Group Policy denied `\\tsclient\share`, so the operator escaped through a native Print dialog and ran the rest of the session through a small HTTP command bridge on port 8080.

The observable sequence:
* The HTA kiosk (`mshta.exe`) exposed a native Print dialog. Print, Find Printer, and `Ctrl+L` launched `cmd.exe` as `vdiuser`.
* The operator started `share/c2.py` on Kali and ran a PowerShell poller (`dh_bridge.ps1`) on the target. The poller requested `/cmd` every 700 milliseconds, executed the returned command, and posted combined output to `/out`.
* Built-in tools read `C:\Windows\Panther\unattend.xml` in place. The answer file held the `svcuser` password as base64 UTF-16LE (`Svc_DH!2024`).
* The `DH_KioskMonitor` service used the unquoted path `C:\Program Files\Darkhaven Kiosk Services\DH Monitor Service\monitor.exe` and ran as `.\dh_admin`. The operator staged `C:\Program Files\Darkhaven.exe` as the path gap, impersonated `svcuser`, and stopped and started the service through the SCM.
* The service-launched payload ran as `dh_admin`, read Flag 3, and copied `dhlog.dll` into `C:\DarkhavenTools\logs\dhlog.dll`, a location writable from the `dh_admin` context.
* The scheduled task `DarkhavenHealthCheck` ran `C:\DarkhavenTools\DarkhavenHealthCheck.exe` as `Administrator` every 60 seconds. The binary called `LoadLibraryA` on `dhlog.dll` from its logs directory.
* The DLL was compiled as `PE32+` x64, ran as `Administrator`, called `NetUserAdd` to create `Syntropy`, added it to Administrators, Remote Management Users, and Remote Desktop Users, and copied the remaining flags to `C:\Users\Public\`.
* The operator authenticated to WinRM on port 5985 as `Syntropy`, confirming administrative access with `(Pwn3d!)`.

Each step was a permitted exception rather than a defeated control. The telemetry still shows a clear, connectable trail.

---

### 2. Endpoint Detection (Sigma): Kiosk HTA Spawning a Command Shell
**Logic:** An HTA kiosk shell should not have a child `cmd.exe` or PowerShell process. In a locked VDI session, a shell child of `mshta.exe` or of a dialog host launched by the kiosk is a high-confidence escape.

```yaml
title: HTA Kiosk Spawns Command Shell
id: syntropy-windows-mshta-kiosk-shell
status: experimental
description: Detects mshta.exe or a kiosk dialog host spawning a command interpreter, indicative of an HTA kiosk escape.
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\mshta.exe'
            - '\explorer.exe'
            - '\rundll32.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: selection_parent and selection_child
level: critical
tags:
    - attack.execution
    - attack.t1218.005
```

---

### 3. Endpoint Detection (Sigma): Command Shell From a Print Dialog Chain
**Logic:** The DarkHaven escape used the kiosk's Print dialog. `rundll32.exe` loading `printui.dll` or an Explorer-hosted print wizard that then spawns `cmd.exe` has no place in a single-application kiosk. Scope this rule to kiosk and VDI host groups so normal desktop printing does not flood the alert queue.

```yaml
title: Command Shell Spawned From Print Dialog Host
id: syntropy-windows-printui-shell-spawn
status: experimental
description: Detects a command interpreter spawned from a print dialog host process chain in a kiosk or VDI session.
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\explorer.exe'
            - '\rundll32.exe'
            - '\PrintIsolationHost.exe'
            - '\splwow64.exe'
    selection_parent_cmd:
        ParentCommandLine|contains:
            - 'printui'
            - 'Print'
            - 'Find Printer'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: selection_parent and selection_parent_cmd and selection_child
level: high
tags:
    - attack.execution
    - attack.t1204.002
```

---

### 4. Endpoint Detection (Sigma): Panther Unattend Credential Read
**Logic:** Reading `C:\Windows\Panther\unattend.xml` is a credential-access step. Alert when a script interpreter or search utility touches the Panther path or references `unattend.xml`. Built-in tools like `type`, `findstr`, and PowerShell make this low-noise for the attacker, so command-line content and file access telemetry both matter.

```yaml
title: Panther Unattend File Access
id: syntropy-windows-panther-unattend-access
status: experimental
description: Detects command-line access to the Panther unattended answer file, a common source of encoded credentials.
logsource:
    category: process_creation
    product: windows
detection:
    selection_path:
        CommandLine|contains:
            - '\Windows\Panther\'
            - 'unattend.xml'
    selection_tool:
        Image|endswith:
            - '\findstr.exe'
            - '\strings.exe'
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: selection_path and selection_tool
level: high
tags:
    - attack.credential_access
    - attack.t1552.001
```

Also apply file-integrity monitoring to `C:\Windows\Panther\`. The answer file is a build artifact and should be removed or access-controlled after imaging.

---

### 5. Endpoint Detection (Sigma): Executable Written to an Unquoted Service Path Gap
**Logic:** The `DH_KioskMonitor` path had spaces and no quotes. Windows resolved `C:\Program Files\Darkhaven.exe` before the real `monitor.exe`. A new executable placed directly in the root of `Program Files` (not inside a vendor subdirectory) is a strong sign of an unquoted path hijack.

```yaml
title: Executable Written Directly to Program Files Root
id: syntropy-windows-programfiles-root-exe
status: experimental
description: Detects an executable or DLL created directly under C:\Program Files or C:\Program Files (x86), matching an unquoted service path gap.
logsource:
    category: file_event
    product: windows
detection:
    selection_root:
        TargetFilename|re: '^C:\\Program Files( \(x86\))?\\[^\\]+\.(exe|dll)$'
    selection_actor:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\certutil.exe'
            - '\copy.exe'
    condition: selection_root and selection_actor
level: high
tags:
    - attack.persistence
    - attack.t1574.001
```

Tune this for legitimate installer workflows. In a kiosk image, no service should be launching binaries from the root of `Program Files` at all. Pair the alert with `sc qc <service>` output showing an unquoted `BINARY_PATH_NAME`.

---

### 6. Endpoint Detection (Sigma): Privileged Scheduled Task Loads DLL From a Writable Directory
**Logic:** The strongest signal in this chain. `DarkhavenHealthCheck.exe` runs as `Administrator` every 60 seconds and loads `dhlog.dll` from `C:\DarkhavenTools\logs`. The parent tools directory allows `BUILTIN\Users` to create files, and the loaded DLL has no business coming from a writable path.

```yaml
title: Scheduled Task Loads DLL From User-Writable Directory
id: syntropy-windows-darkhaven-task-dll-hijack
status: experimental
description: Detects DarkhavenHealthCheck or a similar privileged health-check task loading a DLL from a user-writable directory.
logsource:
    category: image_load
    product: windows
detection:
    selection_image:
        Image|endswith: '\DarkhavenHealthCheck.exe'
    selection_path:
        ImageLoaded|contains:
            - '\DarkhavenTools\logs\'
            - '\Users\Public\'
            - '\ProgramData\'
    condition: selection_image and selection_path
level: critical
tags:
    - attack.privilege_escalation
    - attack.t1574.002
```

Pair the image-load rule with file-integrity monitoring on `C:\DarkhavenTools\logs\` for new `.dll` files. Review every scheduled task and service that loads a plugin. If the load path is writable by `Users`, `Authenticated Users`, or a service account with a weak ACL, the task is an escalation primitive regardless of its stated purpose.

---

### 7. Endpoint Detection (Sigma): Local Account Created by a Non-Interactive Process
**Logic:** The endgame created `Syntropy` through `NetUserAdd` from a DLL loaded by the Administrator-context scheduled task, then added it to three privileged local groups. Account creation is rare and should alert whenever the subject is not an approved interactive administrative workflow.

```yaml
title: Local Admin Account Created by Service Context
id: syntropy-windows-netuseradd-service-context
status: experimental
description: Detects local account creation or privileged group membership changes originating from a non-interactive process.
logsource:
    product: windows
    service: security
detection:
    selection_event:
        EventID:
            - 4720
            - 4732
            - 4728
    filter_expected_subject:
        SubjectUserName|endswith: '$'
    condition: selection_event and not filter_expected_subject
level: high
tags:
    - attack.persistence
    - attack.t1136.001
    - attack.t1098
```

Alert specifically on additions to **Administrators**, **Remote Management Users**, and **Remote Desktop Users** within the same short window. That combination grants an operator durable remote access. On DarkHaven, the creation came from the `Administrator` task context, so baseline the expected actors on each image.

---

### 8. Identity Detection: Newly Created Admin Authenticates Over WinRM
**Logic:** `Syntropy` was created and used for WinRM 5985 access immediately afterwards. A new privileged account that authenticates over WinRM or RDP within minutes of creation is an operator action, not onboarding.

```yaml
title: Newly Created Account Authenticates Over WinRM
id: syntropy-windows-new-admin-winrm-logon
status: experimental
description: Detects a recently created local account authenticating over WinRM or RDP.
logsource:
    product: windows
    service: security
detection:
    selection_logon:
        EventID:
            - 4624
            - 4625
        LogonType:
            - 3
            - 10
    selection_user:
        TargetUserName: 'Syntropy'
    condition: selection_logon and selection_user
level: critical
tags:
    - attack.lateral_movement
    - attack.t1021.006
```

Baseline the members of Administrators, Remote Management Users, and Remote Desktop Users on every VDI image. Any delta on those groups should page. Correlate any 4720 event with a 4624 network or RDP logon for the same `TargetUserName` inside a 15-minute window.

---

### 9. Network Detection (Snort 3): Plain HTTP Command Bridge
**Logic:** The bridge used plain HTTP on port 8080 from the VDI desktop to the operator's VPN address. The poller asked for `/cmd` every 700 milliseconds and posted results to `/out`. A kiosk or VDI host should not originate regular small HTTP requests to an unapproved address.

```bash
# Save as: darkhaven-vdi.rules
alert tcp $HOME_NET any -> $EXTERNAL_NET 8080 (msg:"Syntropy-Detection: Possible HTTP Command Bridge Poll"; flow:to_server,established; content:"GET"; http_method; content:"/cmd"; http_uri; nocase; metadata:service http; sid:1000020; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET 8080 (msg:"Syntropy-Detection: Possible HTTP Command Bridge Output"; flow:to_server,established; content:"POST"; http_method; content:"/out"; http_uri; nocase; metadata:service http; sid:1000021; rev:1;)
```

The bridge existed because mapped drives and `\\tsclient\share` were blocked. Block kiosk and VDI egress to non-approved destinations entirely. A kiosk has no legitimate reason to reach an arbitrary host on port 8080, and repeated GET requests to the same URI every second are easy to summarize in proxy or DNS logs.

---

### 10. Response Playbook
1. **Contain the VDI session and preserve the host:** Suspend or isolate the virtual desktop, then capture the process tree, PowerShell operational logs, scheduled task definitions, service ACLs, `C:\DarkhavenTools\` contents, and the Panther directory before cleanup. Block the bridge destination and port 8080 egress at the perimeter.
2. **Remove the persistence chain:** Delete `C:\Program Files\Darkhaven.exe` and the planted `dhlog.dll` from `C:\DarkhavenTools\logs\`. Quote the `DH_KioskMonitor` `ImagePath`, and remove write access for non-administrative principals from the service directory, the root of `Program Files`, and every directory a scheduled task loads a library from.
3. **Fix the kiosk escape:** Rebuild the kiosk profile without Print dialogs, help links, or any UI path that reaches a command interpreter. Treat the interface as an allow-list of one application and block `mshta.exe` or restrict its execution.
4. **Disable and rotate every exposed account:** Delete `Syntropy`, remove it from all privileged groups, and rotate `vdiuser`, `kioskuser`, `svcuser`, `dh_admin`, and the local Administrator credential. Treat any password that shipped in `unattend.xml` as public.
5. **Remove build-time secrets from the image:** Delete or access-control `C:\Windows\Panther\unattend.xml` in the gold image. Use managed local account passwords and avoid auto-logon secrets in answer files.
6. **Restrict egress and hunt for the same pattern elsewhere:** A VDI desktop should not reach arbitrary external hosts on 8080. Search every image for unquoted service paths, privileged tasks loading from user-writable directories, new executables in the root of `Program Files`, and local admin group deltas. These misconfigurations come from image templates, so one instance implies others.

---
*Syntropy Security Field Manual*
