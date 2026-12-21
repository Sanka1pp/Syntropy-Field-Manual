| 📡 **[Mission Report](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Queued/README.md)** | 🧠 **[Mental Model](../00-Mental-Models/The-Ambient-Credential.md)** |

# Syntropy Defense Protocol | [54nK4lP3x3]

## 🛡️ Detection Engineering: Queued Artifacts

### 1. Threat Context
The [Queued Operation](https://github.com/Sanka1pp/HackNotes/blob/main/HackSmarter/Queued/README.md) started on an Ubuntu EC2 instance running a Flask application called Nyan CMS on port 8080 and ended with root access through a web-to-cloud chain.

The observable sequence:
* A local file inclusion in the editor's `file` parameter allowed reading `/proc/self/environ`, which contained long-lived AWS access keys for the IAM user `web`.
* Using those keys, the operator enumerated SQS and found a `reports` queue consumed every minute by a cron job running `report.sh` as `gregor`.
* A crafted SQS message used `filename=../.ssh/authorized_keys, content=<public key>` to write an attacker SSH key without path validation.
* `gregor` had a second IAM user's credentials on disk. Those credentials read an encrypted backup from S3 and decrypted it with KMS to recover the root SSH private key.

The chain crossed web application, Linux host, IAM, SQS, S3, and KMS boundaries. Detection must cover each one.

---

### 2. Network Detection (Snort 3): Process Environment File Read
**Logic:** An HTTP request referencing `/proc/self/environ`, `/proc/self/cmdline`, or parent process environments is almost never legitimate. Match traversal to those paths in the URI or parameters.

```bash
# Save as: queued.rules
alert tcp $EXTERNAL_NET any -> $HOME_NET 8080 (msg:"Syntropy-Detection: Web LFI Attempt Reading Process Environment"; flow:to_server,established; content:"/proc/self/environ"; http_uri; nocase; metadata:service http; sid:1000020; rev:1;)
```

Also alert on encoded and path-normalized variants, and on generic traversal patterns (`../`) targeting `/proc/`. In the application edge log, flag any request where `file` resolves outside the intended content directory. The better fix is to replace the file path parameter with an opaque template identifier.

---

### 3. Cloud Detection (Sigma): SQS Queue Purge by IAM User
**Logic:** The application is a producer and should only call `SendMessage`. `ListQueues`, `GetQueueAttributes`, `PurgeQueue`, and `ReceiveMessage` from a long-lived IAM user are high-signal reconnaissance or staging behavior. The Queued operator purged stale messages before injecting the SSH key.

```yaml
title: SQS Queue Purged by IAM User
id: syntropy-aws-sqs-purgequeue
status: experimental
description: Detects a long-lived IAM user purging an SQS queue, a destructive step often used to clear stale messages before injection.
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: 'sqs.amazonaws.com'
        eventName: 'PurgeQueue'
        userIdentity.type: 'IAMUser'
    condition: selection
level: high
tags:
    - attack.impact
    - attack.t1485
```

---

### 4. Cloud Detection (Sigma): IAM User Activity Outside Workload Network
**Logic:** A long-lived IAM user key tied to an EC2 workload should only be used from that workload's network range. Calls from a VPN or external address indicate key exfiltration. Adapt the username and CIDR to the environment; in Queued the principal was `web`.

```yaml
title: EC2 Workload IAM User Used From External IP
id: syntropy-aws-iamuser-external-source
status: experimental
description: Detects programmatic SQS or STS calls by an EC2 application IAM user from outside expected internal ranges.
logsource:
    product: aws
    service: cloudtrail
detection:
    selection_user:
        userIdentity.type: 'IAMUser'
        userIdentity.userName: 'web'
    selection_events:
        eventSource:
            - 'sqs.amazonaws.com'
            - 'sts.amazonaws.com'
    filter_expected:
        sourceIPAddress|cidr:
            - '10.0.0.0/8'
            - '172.16.0.0/12'
    condition: selection_user and selection_events and not filter_expected
level: high
tags:
    - attack.initial_access
    - attack.t1078.004
```

Also alert on `aws sts get-caller-identity` bursts, queue enumeration, and any `SendMessage` whose body does not match the expected schema. CloudTrail does not record the message body by default, so pair this with application-side queue validation.

---

### 5. Endpoint Detection (Sigma): Cron Script Writes SSH Authorized Keys
**Logic:** Updates to `authorized_keys` are rare and should come from configuration management, not from a queue-processing script running under cron. Alert on the write and capture the parent process chain.

```yaml
title: Cron Processing Script Writes SSH Authorized Keys
id: syntropy-linux-cron-authorized-keys-write
status: experimental
description: Detects a queue report processing script modifying a user's SSH authorized_keys file.
logsource:
    category: file_event
    product: linux
detection:
    selection_target:
        TargetFilename|endswith: '/.ssh/authorized_keys'
    selection_process:
        Image|endswith:
            - '/report.sh'
            - '/bash'
            - '/sh'
    condition: selection_target and selection_process
level: critical
tags:
    - attack.persistence
    - attack.t1098.004
```

If the host does not run Sysmon for Linux, add an auditd watch and forward the audit log:

```bash
# Watch SSH key material and cron script execution
-w /home/gregor/.ssh/authorized_keys -p wa -k ssh_authorized_keys_write
-w /opt/report.sh -p wa -k queue_report_script
```

Tune the usernames and script paths. A write to `authorized_keys` by `report.sh` during the same window as an SQS message is a confirmed injection.

---

### 6. Cloud Detection (Sigma): KMS Decrypt by Long-Lived IAM User
**Logic:** KMS is a policy boundary. If a long-lived IAM user decrypts a backup from outside the workload, treat it as credential misuse even though the cryptographic operation succeeded. The Queued operator used `gregor`'s on-disk key from Kali to decrypt the backup envelope.

```yaml
title: KMS Decrypt by IAM User From External IP
id: syntropy-aws-kms-decrypt-external
status: experimental
description: Detects a long-lived IAM user calling KMS Decrypt from outside expected workload or corporate networks.
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: 'kms.amazonaws.com'
        eventName: 'Decrypt'
        userIdentity.type: 'IAMUser'
    filter_internal:
        sourceIPAddress|cidr:
            - '10.0.0.0/8'
            - '172.16.0.0/12'
            - '203.0.113.0/24'
    condition: selection and not filter_internal
level: high
tags:
    - attack.credential_access
    - attack.t1552
```

Replace the example CIDR with your approved egress range. Also alert on `GetObject` against backup buckets from unexpected principals and on `kms:Decrypt` calls made shortly after S3 reads by the same principal.

---

### 7. Response Playbook
1. **Contain cloud access:** Disable and rotate the `web` and `gregor` IAM access keys immediately. Review CloudTrail for every action taken by both users from the first anomalous source IP onward.
2. **Contain the host:** Remove the injected `authorized_keys` entry, terminate active SSH sessions, and snapshot the instance before remediation.
3. **Fix the application and consumer:** Patch the LFI by replacing file paths with opaque identifiers. Parse SQS messages as structured data, allowlist filenames, resolve the final path, and reject any path that escapes the intended directory.
4. **Remove ambient credentials:** Move the Flask app to an EC2 instance role with only `sqs:SendMessage` on its queue. Remove long-lived keys from environment variables and disk. Give `gregor` no AWS credentials unless the role requires them.
5. **Tighten KMS and S3:** Restrict `kms:Decrypt` and `s3:GetObject` to named workload roles. Re-encrypt or rotate any secret whose plaintext was exposed, including the root SSH key.
6. **Hunt for similar exposure:** Search application logs for `file=` traversal, runtime telemetry for `/proc/self/environ` reads, and validate that no other queue consumer trusts attacker-controlled path fields.

---
*Syntropy Security Field Manual*
