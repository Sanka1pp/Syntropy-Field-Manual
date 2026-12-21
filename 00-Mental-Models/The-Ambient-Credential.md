| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Queued/README.md)** | 🛡️ **[Detection Rules](../02-Detection-Engineering/Detection-Queued-Artifacts.md)** |

# Syntropy Mental Models | [54nK4lP3x3]

## 🧠 The Ambient Credential

> *"The environment is not a vault. It is a copy handed to every child process."*

### 1. The Concept
An **Ambient Credential** is authority that a workload carries without ever asking for it. It can be a long-lived access key injected into an environment variable, a credential file left on disk, or a workload identity with broad permissions. The application did not choose to expose it. It simply runs inside a context where the secret is always available.

That changes what a small bug means. A file-read flaw is no longer just a file-read flaw. If the runtime process can read a cloud key, then local file inclusion becomes cloud control-plane access. The operating system user and the cloud identity are separate principals, but the compromised process sits at the intersection of both.

Message queues create a second ambient trust boundary. A consumer trusts that messages in the queue came from an authorized producer and were formatted safely. When a producer is compromised, that trust lets the attacker drive a privileged worker.

### 2. Case Study: Queued
In the [Queued operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Queued/README.md), the chain crossed three boundaries without ever breaking cryptography.

* **Web LFI to IAM user:** The Flask application's `file` parameter was vulnerable to local file inclusion. Reading `/proc/self/environ` exposed a long-lived AWS access key for the `web` user. Because the key belonged to an IAM user rather than an assumed role, it was persistent until rotated.
* **Queue injection to OS shell:** Enumeration found an SQS queue consumed every minute by `report.sh` as `gregor`. The script parsed a `filename` field without constraining the path. A crafted message wrote an attacker key to `~/.ssh/authorized_keys`, turning cloud message injection into an SSH foothold.
* **OS to cloud to root:** `gregor` had a second IAM user's credentials on disk. Those credentials could read an encrypted backup from S3 and call KMS `Decrypt`. The KMS key material never left AWS. The attacker simply inherited a principal that was allowed to decrypt, and the plaintext was the root SSH private key.

### 3. The Syntropy Application
When a file-read primitive appears on a cloud-hosted service, treat every secret reachable from that process as compromised.

* **Identify the principal:** Determine whether the credential is a persistent IAM user key or a temporary role. The principal type changes the blast radius and the response.
* **Map queue consumers:** For every queue the identity can write to, find the consumer, its execution identity, and how it parses message fields.
* **Read the consumer source:** Message format assumptions are code. Path fields, filenames, and shell interpolation are prime injection points.
* **Follow policy boundaries:** A KMS key or S3 bucket is only as strong as the permission policy attached to it.

### 4. Defensive Application
* **Use instance roles, not environment keys:** Prefer short-lived workload identity issued by the instance metadata service or OIDC. Never place long-lived IAM user keys in process environments.
* **Scope IAM permissions:** The `web` producer should only be able to send messages to its specific queue. The consumer should only read the queue and write to an approved path.
* **Validate queue messages:** Parse structured data, allowlist filenames, resolve and enforce the destination directory, and reject traversal sequences.
* **Restrict KMS and S3:** Use key policies and bucket policies that name exact roles, and alert on `Decrypt` or backup reads from unexpected source IPs.
* **Instrument secret access:** Alert on LFI patterns in web logs, runtime reads of `/proc/self/environ`, writes to `authorized_keys`, and CloudTrail calls from long-lived IAM users outside expected networks.

**Rule:** Every secret a service can read without asking is a secret an attacker inherits the moment they run code as that service.

---
*Syntropy Security Tradecraft Archives*
