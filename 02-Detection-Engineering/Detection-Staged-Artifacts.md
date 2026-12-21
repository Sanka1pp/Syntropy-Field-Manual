| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Staged/WRITEUP.md)** | 🧠 **[Mental Model](../00-Mental-Models/The-Inherited-Trust.md)** |

# Syntropy Defense Protocol | [54nK4lP3x3]

## 🛡️ Detection Engineering: Staged Artifacts

### 1. Threat Context
The [Staged Operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Staged/WRITEUP.md) compromised a Windows Server 2022 web tier running XAMPP (Apache 2.4.58 and PHP 8.0.30) and used it as a trusted bridge to a separate Ubuntu 22.04 MariaDB host.

The observable sequence:
* An unrestricted PHP upload handler allowed a web shell to execute as the Apache service account `j.smith`.
* Windows Defender was enabled, so the operator used signed `reg.exe` to read the Winlogon `DefaultPassword` and `DefaultUserName` values for `p.richardson`.
* A Go tunnel client (`chisel.exe`) was uploaded into the webroot and launched with a hidden PowerShell `Start-Process` call.
* The Windows host originated an outbound reverse tunnel so Kali could query MariaDB locally on `127.0.0.1:13306`.

Each step left host, file, process, or network telemetry. The weakness was not a lack of controls; it was relying on signature-only controls while the operator lived off the land.

---

### 2. Endpoint Detection (Sigma): Web Shell Process Lineage
**Logic:** Apache or PHP on Windows should not spawn `cmd.exe`, PowerShell, or `reg.exe`. A web-accessible `.php` file that reaches command execution appears as a child process of `httpd.exe` or `php.exe`.

```yaml
title: Command Shell Spawned by XAMPP Apache
id: syntropy-windows-xampp-webshell
status: experimental
description: Detects command shells or registry tools spawned by Apache/PHP on a Windows XAMPP host.
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\httpd.exe'
            - '\php.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\reg.exe'
    condition: selection_parent and selection_child
level: critical
tags:
    - attack.persistence
    - attack.t1505.003
```

---

### 3. Endpoint Detection (Sigma): Winlogon Secret Read
**Logic:** Reading `DefaultPassword` from the Winlogon registry key is rare and should alert whenever it happens outside an approved administrative workflow. On Staged, it was executed through the web shell using signed `reg.exe`.

```yaml
title: Winlogon DefaultPassword Registry Query
id: syntropy-windows-winlogon-defaultpassword
status: experimental
description: Detects command-line access to the plaintext Winlogon DefaultPassword registry value.
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith:
            - '\reg.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
    selection_content:
        CommandLine|contains: 'DefaultPassword'
    condition: selection_image and selection_content
level: high
tags:
    - attack.credential_access
    - attack.t1552.002
```

Also audit the Winlogon key itself. If auto-logon is required, use a dedicated low-privilege account and store the secret in LSA secrets or a managed service identity rather than `DefaultPassword`.

---

### 4. Endpoint Detection (Sigma): Tunnel Client and Hidden Launch
**Logic:** Detect a binary named `chisel.exe` invoked as a client with a remote forward (`R:`), and correlate it with a hidden PowerShell `Start-Process` launched by the web server. Binary renaming defeats the filename match, so pair this rule with the process-lineage and file-integrity rules.

```yaml
title: Chisel Client With Remote Port Forward
id: syntropy-windows-chisel-client-forward
status: experimental
description: 'Detects chisel client execution configured with an R: remote listener.'
logsource:
    category: process_creation
    product: windows
detection:
    selection_image:
        Image|endswith: '\chisel.exe'
    selection_args:
        CommandLine|contains:
            - ' client '
            - ' R:'
    condition: selection_image and selection_args
level: high
tags:
    - attack.command_and_control
    - attack.t1572
```

```yaml
title: Hidden PowerShell Start-Process From Web Server
id: syntropy-windows-httpd-hidden-powershell
status: experimental
description: Detects Apache spawning PowerShell with Start-Process and WindowStyle Hidden.
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\httpd.exe'
            - '\php.exe'
    selection_ps:
        Image|endswith: '\powershell.exe'
        CommandLine|contains|all:
            - 'Start-Process'
            - '-WindowStyle'
            - 'Hidden'
    condition: selection_parent and selection_ps
level: critical
tags:
    - attack.defense_evasion
    - attack.t1564.003
```

---

### 5. File Integrity Monitoring: Executable Dropped in Uploads
**Logic:** Upload directories inside the webroot should hold user content, not executables or scripts. Alert on new `.exe`, `.dll`, or script files written under `htdocs\...\uploads\`.

```yaml
title: Executable Written to Webroot Uploads
id: syntropy-windows-webroot-upload-executable
status: experimental
description: Detects executable or script files written beneath an application uploads directory inside htdocs.
logsource:
    category: file_event
    product: windows
detection:
    selection_path:
        TargetFilename|contains|all:
            - '\htdocs\'
            - '\uploads\'
    selection_ext:
        TargetFilename|endswith:
            - '.exe'
            - '.dll'
            - '.com'
            - '.scr'
            - '.bat'
            - '.ps1'
            - '.php'
    condition: selection_path and selection_ext
level: high
tags:
    - attack.persistence
    - attack.t1105
```

Tune the `.php` extension if the application legitimately writes PHP content to uploads. In Staged, the existing shell lived at `/hacksmarter/shell.php`, so also alert on new or modified `.php` files anywhere under `htdocs\hacksmarter\`.

---

### 6. Network Detection (Snort 3): Outbound WebSocket Tunnel
**Logic:** A web server should not initiate WebSocket sessions to arbitrary external or VPN hosts. Chisel performs an HTTP WebSocket upgrade and commonly presents a `Go-http-client` user agent. The rule below is a starting point; correlate with the destination not being an approved egress proxy.

```bash
# Save as: staged.rules
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Syntropy-Detection: Possible Chisel Reverse Tunnel WebSocket"; flow:to_server,established; content:"GET"; http_method; content:"Upgrade: websocket"; http_header; nocase; content:"Go-http-client"; http_header; nocase; metadata:service http; sid:1000010; rev:1;)
```

The outbound connection on Staged went from the Windows web tier to the Kali VPN address on port 8080. Restrict server egress to known update and application endpoints, alert on long-lived outbound HTTP sessions, and log DNS for unexpected destinations.

---

### 7. Response Playbook
1. **Isolate the web tier:** Preserve process trees, PowerShell operational logs, Apache access logs, and Prefetch before shutdown. Block the destination tunnel endpoint at the perimeter.
2. **Remove persistence and the initial access path:** Delete the web shell and uploaded tunnel client, then fix the upload handler. Use an extension allowlist, validate MIME and file signatures, rename uploads, and move storage outside the webroot.
3. **Rotate every exposed credential:** Treat `j.smith`, the Winlogon auto-logon account, the MariaDB account, and any XAMPP credentials as compromised. Remove auto-logon or migrate to a managed account.
4. **Hunt for use of the tunnel:** Review MariaDB general and error logs for queries from the web host outside expected application behavior. Check for token or configuration table access.
5. **Improve segmentation:** Do not rely on "only the web tier can reach the database" as the sole control. Restrict egress from the web tier, use per-service database identities, and require least-privilege grants.

---
*Syntropy Security Field Manual*
