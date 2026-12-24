| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Shadowgate-2/WRITEUP.md)** | 🛡️ **[Detection Rules](../02-Detection-Engineering/Detection-Shadowgate-2-Artifacts.md)** |

# Syntropy Mental Models | [54nK4lP3x3]

## 🧠 The Enrollment Agent Trust

> *"A certificate that can ask for another certificate is a skeleton key with a signature."*

### 1. The Concept
An **Enrollment Agent Trust** is the authority a certificate authority gives one principal to request certificates on behalf of other identities. In Active Directory Certificate Services, a template with the Certificate Request Agent extended key usage turns its holder into a delegated enrollment principal. The certificate authority does not ask the final subject to prove possession of its own private key; it trusts the enrollment agent certificate and the signature on the request.

That trust relationship is the escalation primitive. A normal user certificate proves one identity. An enrollment agent certificate proves the right to name another identity in a request. When the certificate authority accepts an on-behalf-of request without manager approval or additional authorized signatures, the enrollment agent can obtain a usable authentication certificate for any principal the template permits.

ESC3 works because it separates the identity that authenticates from the identity that is issued. The operator first satisfies the enrollment-agent condition by obtaining a Certificate Request Agent certificate. The operator then uses that certificate to request a certificate for a higher-privileged target from a template that supports client authentication. The certificate authority signs the request, and the resulting PFX authenticates as the target.

### 2. Case Study: Shadowgate 2
In the [Shadowgate 2 operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Shadowgate-2/WRITEUP.md), the chain reached ADCS through `sam.h`. The earlier steps moved from the `dev.shadowgate.local` upload portal to `mitch.r`, then through `milo.w`, `svc_mssql`, `bogdan.r`, and `oscar.m`. `oscar.m` restored the deleted `sam.h` account from the Active Directory Recycle Bin and reset its password.

* **Trust relationship:** `Shadowgate-CA` trusted `sam.h` to enroll in the `Shadowgate-EnrollmentAgent` template. The template carried the Certificate Request Agent extended key usage and allowed `sam.h` to request certificates for other users.
* **Why ESC3 worked:** The template was enabled, required no manager approval, and had no authorized signature requirement. The same certificate authority also exposed an ESC7 `ManageCA` permission to `sam.h`, but the enrollment-agent template provided the shorter path.
* **Minimal escalation path:** `sam.h` requested a `Shadowgate-EnrollmentAgent` certificate, used it in an on-behalf-of request for `SHADOWGATE\Administrator` against the `User` template, received `administrator.pfx`, and authenticated with the certificate through the LDAP shell to reset the `Administrator` password.
* **Network constraint:** The CA RPC endpoint was not reachable directly from the operator's VPN, so the operation staged a chisel client on the domain controller and used a reverse SOCKS tunnel for the enrollment requests. The LDAP shell and WinRM steps ran directly against the domain controller afterward.

The certificate was the trust escalation. `sam.h` never knew the `Administrator` password. The certificate authority accepted a request signed by an identity the PKI already trusted to speak for another account.

### 3. The Syntropy Application
When ADCS is present, enumerate certificate templates and CA ACLs before treating a low-privileged domain account as a dead end.

* **Look for Certificate Request Agent templates:** Check templates whose extended key usage includes Certificate Request Agent and whose enrollment rights include ordinary users or service accounts.
* **Check on-behalf-of policy:** A template that allows the agent to enroll for another principal is useful only when the certificate authority will issue the request without manager approval, authorized signatures, or a restricted subject.
* **Follow the path in order:** Obtain the enrollment-agent certificate, request a client-authentication certificate for the target, then use the target certificate for LDAP shell, PKINIT, or another authentication service.
* **Treat a deleted account as recoverable:** The Shadowgate 2 chain restored `sam.h` from the Recycle Bin before using its enrollment rights. Deleted-object recovery can return old permissions to the directory.
* **Use the trusted network path only where needed:** A reverse SOCKS tunnel solved the CA RPC reachability problem without exposing the certificate authority to the operator's host.

### 4. Defensive Application
* **Restrict enrollment-agent rights:** Remove `Enroll` and on-behalf-of permissions from broad groups on templates that carry the Certificate Request Agent extended key usage.
* **Require approval for sensitive templates:** Enable manager approval and authorized signatures on any template that can issue client-authentication certificates for privileged accounts.
* **Harden CA ACLs:** Audit `ManageCA`, `ManageCertificates`, and `WriteDacl` on the certificate authority object. The ESC7 permission on `sam.h` was a second dangerous grant even though the operation did not need it.
* **Monitor certificate issuance:** Alert on enrollment requests and issued certificates for Certificate Request Agent templates, and on on-behalf-of requests where the requester differs from the subject or SAN.
* **Audit deleted-object recovery:** Restoring an account from the Recycle Bin should be a reviewed administrative action, especially when the restored principal can enroll certificates.
* **Treat certificate authentication as credential access:** A PFX that authenticates as a privileged account is equivalent to that account's password. Alert on certificate-based LDAP binds and password resets from certificate authenticated sessions.

**Rule:** If the certificate authority trusts one identity to name another, the enrollment-agent certificate is a privilege-escalation token. Protect it like an administrative credential.

---
*Syntropy Security Tradecraft Archives*
