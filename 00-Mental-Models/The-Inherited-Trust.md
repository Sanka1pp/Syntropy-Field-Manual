| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Staged/WRITEUP.md)** | 🛡️ **[Detection Rules](../02-Detection-Engineering/Detection-Staged-Artifacts.md)** |

# Syntropy Mental Models | [54nK4lP3x3]

## 🧠 The Inherited Trust

> *"You do not need to break the vault if the guard walks you in."*

### 1. The Concept
**Inherited Trust** is the advantage an operator gains when they compromise an intermediary that other systems already trust. The compromised host does not just give up its own data. It hands over its network position, its service accounts, and its allowed toolset.

In segmented networks, defenders often protect a sensitive system by limiting *which host* can reach it rather than *which identity* is using the connection. That works until the trusted host is compromised. From that point on, every attacker action that originates from the trusted host looks like normal traffic.

The same pattern applies at the endpoint. When an operator uses built-in, signed operating system utilities, they inherit the trust defenders have placed in those binaries. Signature-based controls see a legitimate Microsoft tool, not a payload.

### 2. Case Study: Staged
In the [Staged operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Staged/WRITEUP.md), the chain depended on two forms of inherited trust.

* **Inherited network reach:** Kali could not reach `sqlsrv.hacksmarter:3306`, but the Windows web tier could. Instead of routing from Kali, the operator started a reverse tunnel from the compromised web server. The database saw a connection from the trusted web host, because that is exactly where the connection came from.
* **Inherited execution trust:** Windows Defender was enabled, so the operator avoided credential-dumping and privilege-escalation binaries. The Winlogon auto-logon password was read with signed `reg.exe`, and the tunnel client was a Go binary with no known-bad signature. The tools were not invisible; they were simply not what signature-only detection expected.

The lab also included a deliberate red herring: `C:\xampp\passwords.txt` advertised the stock local XAMPP MySQL account with a blank password. It did not apply to the hardened MariaDB host. Inherited trust must be mapped honestly. The web tier could reach the database, but it did not automatically own every credential on either host.

### 3. The Syntropy Application
When you compromise an intermediary, stop asking "what is on this host?" and start asking "what does this host already have permission to do?"

* **Pivot through the trusted path:** If the target filters your source IP, look for a compromised host that is already allowed.
* **Live off the land:** Prefer signed administrative binaries and benign-looking tooling when endpoint controls block known offensive tools.
* **Verify inherited access:** Test what the host can actually reach and authenticate to. Do not assume a host's files describe the real remote environment.
* **Treat the web tier as a bridge, not a destination:** The first shell is often valuable because of where it sits, not what it stores.

### 4. Defensive Application
* **Micro-segment the database by identity, not only by host:** Require the web application to authenticate with its own least-privilege database account, and restrict which accounts can query sensitive tables.
* **Restrict outbound traffic:** A web server should not be able to open arbitrary long-lived tunnels to the internet or VPN range. Allowlist required egress and alert on WebSocket or non-standard HTTP sessions.
* **Detect behavior, not names:** Monitor for service processes spawning shells, registry tools, or script interpreters, and alert on new executables written into web-accessible directories.
* **Remove plaintext secrets:** Disable auto-logon where possible and audit the Winlogon key for `DefaultPassword`.

**Rule:** When an attacker compromises a host, they inherit its permissions, its network path, and its allowlist. Defenders have to assume the same.

---
*Syntropy Security Tradecraft Archives*
