| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/DarkHaven-VDI/WRITEUP.md)** | 🛡️ **[Detection Rules](../02-Detection-Engineering/Detection-DarkHaven-VDI-Artifacts.md)** |

# Syntropy Mental Models | [54nK4lP3x3]

## 🧠 The Permitted Exception

> *"You do not have to defeat the lock. You only have to use something the lock still allows."*

### 1. The Concept
**Permitted Exception** is the gap left behind when a control is designed as a list of things to block instead of a description of what the system must allow. Every hardened host still has to be usable, and every feature it keeps is reachable by an attacker standing in front of it.

Deny-lists fail in a predictable way. The defender enumerates the threats they can name: Task Manager, the Run box, the shell, external drives. Features nobody listed stay open because they are considered normal. On a kiosk, the Print dialog is a normal feature. It is also a file browser with a command execution path, and it is still present after the kiosk shell takes over the desktop.

The same shape repeats deeper in the stack. A service path without quotes is a formatting detail that nobody added to a threat list. A scheduled task that loads a plugin from a writable folder is a deployment convenience. A password policy that rejects the account name as a literal substring is a check that one character substitution gets past. Each one is an allowed behavior performing exactly what it was configured to do.

### 2. Case Study: DarkHaven VDI
In the [DarkHaven VDI operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/DarkHaven-VDI/WRITEUP.md), the chain was a sequence of permitted exceptions.

* **Permitted interface:** The HTA kiosk under `mshta.exe` blocked local drive mounts, and RDS Group Policy denied `\\tsclient\share`. None of that stopped the kiosk's own native Print dialog. With Print, Find Printer, and `Ctrl+L`, the address bar launched `cmd.exe` as `vdiuser`. The escape used a dialog the kiosk still needed.
* **Permitted channel:** Drive redirection was closed, so file transfer over RDP was unavailable. The operator used plain HTTP on port 8080 instead: a poller asked `/cmd` every 700 milliseconds, ran the returned command, and posted output to `/out`. The channel survived the RDP disconnects that kept killing one-shot shells and read Flag 1 from `C:\VDIData\flag1.txt`.
* **Permitted credential:** Panther left `C:\Windows\Panther\unattend.xml` in place. Its `<Password>` value was base64 of UTF-16LE text, not encryption, and decoded to `svcuser / Svc_DH!2024`. The account was a regular user, yet it had full control of the service directory on the monitor service path.
* **Permitted write and permitted path:** `DH_KioskMonitor` ran from the unquoted `C:\Program Files\Darkhaven Kiosk Services\DH Monitor Service\monitor.exe` under the identity `.\dh_admin`. The SCM resolves unquoted paths by trying each space-delimited prefix. The operator placed `Darkhaven.exe` at `C:\Program Files\Darkhaven.exe` and triggered the service. Direct `sc start` was denied to the unprivileged session, and the token lacked `SeShutdownPrivilege` for a reboot, so a helper impersonated `svcuser` and issued a stop/start through the SCM. The service launched the staged executable as `dh_admin`, which read Flag 3 from `C:\Users\dh_admin\Desktop\flag3.txt` and copied the next-stage DLL into `C:\DarkhavenTools\logs\dhlog.dll`.
* **Permitted search order:** The scheduled task `DarkhavenHealthCheck` ran as `Administrator` every 60 seconds and called `LoadLibraryA` on `dhlog.dll` from `C:\DarkhavenTools\logs`. `C:\DarkhavenTools` allowed `BUILTIN\Users` to create files, and the `dh_admin` context could write into `logs`. The task loaded the operator's x64 DLL as Administrator. The DLL created the local account `Syntropy` and added it to Administrators, Remote Management Users, and Remote Desktop Users.
* **Permitted password:** The local policy rejected `Syntropy4DaWin!` with `NetUserAdd` error `2245` because the password contained the account name. The leet variant `5yntropy4DaWin!` satisfied the same complexity rules while avoiding the literal substring. The new admin authenticated over WinRM 5985 and returned `(Pwn3d!)`.

The engagement also marked the edge of this model. Several in-memory potato-style elevation tools and a credential dumper were refused by application control. Those techniques were the ones the controls were written to name. The permitted exceptions survived because no rule covered them.

### 3. The Syntropy Application
When a host looks locked down, list what it is still allowed to do and test each item against the permissions in front of it.

* **Read controls as deny-lists:** Ask what the policy names, then ask what it leaves out. The unnamed features are the exposed ones.
* **Enumerate interfaces, not only binaries:** Dialogs, file pickers, help links, and print wizards are execution surfaces. A blocked shell matters little if a permitted dialog can open one.
* **Inspect ACLs before writing exploits:** Unquoted paths, writable service directories, and writable DLL load paths are configuration mistakes. They are faster and quieter than a memory-corruption route.
* **Follow the timer:** Any service or scheduled task that runs as a privileged account will load something from somewhere. Find the load path and check who can write to it.
* **Read policy as text:** Complexity rules that match a literal string can be satisfied by a character substitution. Verify the rule's behavior rather than trusting its description.
* **Keep the channel boring when the session is unstable:** Use the host's own built-in tools where application control blocks offensive binaries. In DarkHaven, the bridge existed because the session could not keep a mapped drive and could not keep a stable RDP connection.

### 4. Defensive Application
* **Allow-list the interface:** A kiosk should expose one application with no print wizard, help link, or file dialog that reaches the filesystem or a command interpreter. Remove the desktop and its shell paths rather than layering restrictions on top of them.
* **Quote every service path:** Audit `ImagePath` values as routine configuration hygiene. Also remove write access for service accounts from their own service directories and from the root of `Program Files`.
* **Keep privileged load paths out of writable locations:** Scheduled tasks and services that load libraries from user-writable directories hand out Administrator or SYSTEM execution on a timer.
* **Write policy to the intent:** Reject passwords that resemble the account name, including leet and case variants, and test the policy before relying on it.
* **Remove build-time secrets from the image:** Delete or restrict `C:\Windows\Panther\unattend.xml` and similar answer files in the gold image. Treat any credential that shipped there as public.
* **Watch the permitted features:** Log dialog-spawned shells, outbound polling traffic, DLL creation in tool directories, and privileged group changes. Those events expose the exception before the operator finishes the chain.

**Rule:** Hardening that lists what to block will always miss something the host still needs. Attackers only need the list to be incomplete.

---
*Syntropy Security Tradecraft Archives*
