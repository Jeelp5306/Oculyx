# Agent Setup Guide

> **Status:** starting templates, not yet run on real devices. Test each on a lab machine. Use a current Fluent Bit release and check option names against its documentation.

Replace `ingest.siem.example` with your server. Install only on devices you are authorised to monitor, and tell their users.

## 1. Before you start
- Time sync (NTP) enabled.
- Outbound HTTPS to the ingest server.
- A one-time token from Devices, Add device.
- The server's CA certificate (`ca.crt` in its CA directory, `data/ca` by default), copied by a trusted route. Never skip certificate verification, and never copy `ca.key` or `server.key`.
- The name or IP agents connect to must be in the server's certificate. The server's own hostname and addresses are included automatically; list any others (DNS names, NAT or Docker host addresses) in `SIEM_AGENT_HOSTNAMES`, comma separated, then restart the server.

The standalone forwarder (`agents/forwarder`) does everything in sections 2 to 4 except the audit settings: `siem-forwarder -install -server "https://<server>:8443" "<TOKEN>"` enrols the device and sets it to start at boot. The steps below are for Fluent Bit.

## 2. Enrolment (Linux and macOS)
Needs `curl`, `openssl`, `jq`. Run with `sudo sh enroll.sh TOKEN`, with `ca.crt` in the current folder.

```sh
#!/bin/sh
set -eu
umask 077
DIR=/etc/siem-agent
HOST=ingest.siem.example:8443
mkdir -p "$DIR"
cp ca.crt "$DIR/ca.crt"
openssl req -new -newkey rsa:3072 -nodes -subj "/CN=pending" \
  -keyout "$DIR/client.key" -out "$DIR/client.csr"
OS=linux
[ "$(uname)" = "Darwin" ] && OS=macos
jq -n --arg t "$1" --rawfile c "$DIR/client.csr" --arg h "$(hostname)" --arg o "$OS" \
  '{token:$t, csr:$c, hostname:$h, os:$o}' |
  curl -fsS --cacert "$DIR/ca.crt" -H "Content-Type: application/json" \
    --data-binary @- "https://$HOST/v1/enroll" > "$DIR/enroll.json"
jq -er .certificate "$DIR/enroll.json" > "$DIR/client.crt"
rm "$DIR/enroll.json" "$DIR/client.csr"
echo "Enrolled."
```
A token passed on the command line can be seen in process lists and shell history. It is single use, but prompt for it in your production installer.

## 3. Linux

Install Fluent Bit from its official packages, plus `auditd`.

`/etc/audit/rules.d/siem.rules`:
```text
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/systemd/system/ -p wa -k persistence
-w /etc/cron.d/ -p wa -k persistence
```
Load with `sudo augenrules --load`.

`/etc/fluent-bit/fluent-bit.yaml`:
```yaml
service:
  flush: 5
  storage.path: /var/lib/siem-agent/buffer

pipeline:
  inputs:
    - name: systemd
      tag: linux.journald
      db: /var/lib/siem-agent/journald.db
      read_from_tail: on
      storage.type: filesystem
    - name: tail
      tag: linux.auditd
      path: /var/log/audit/audit.log
      db: /var/lib/siem-agent/auditd.db
      storage.type: filesystem
    - name: dummy
      tag: heartbeat
      dummy: '{"type":"heartbeat","agent_version":"1.0.0"}'
      interval_sec: 60
      rate: 1

  outputs:
    - name: http
      match: linux.journald
      host: ingest.siem.example
      port: 8443
      uri: /v1/ingest
      format: json
      json_date_format: iso8601
      compress: gzip
      header: X-SIEM-Source linux.journald
      tls: on
      tls.verify: on
      tls.verify_hostname: on
      tls.ca_file: /etc/siem-agent/ca.crt
      tls.crt_file: /etc/siem-agent/client.crt
      tls.key_file: /etc/siem-agent/client.key
      retry_limit: no_limits
      storage.total_limit_size: 1G
    - name: http
      match: linux.auditd
      host: ingest.siem.example
      port: 8443
      uri: /v1/ingest
      format: json
      json_date_format: iso8601
      compress: gzip
      header: X-SIEM-Source linux.auditd
      tls: on
      tls.verify: on
      tls.verify_hostname: on
      tls.ca_file: /etc/siem-agent/ca.crt
      tls.crt_file: /etc/siem-agent/client.crt
      tls.key_file: /etc/siem-agent/client.key
      retry_limit: no_limits
      storage.total_limit_size: 1G
    - name: http
      match: heartbeat
      host: ingest.siem.example
      port: 8443
      uri: /v1/heartbeat
      format: json
      tls: on
      tls.verify: on
      tls.verify_hostname: on
      tls.ca_file: /etc/siem-agent/ca.crt
      tls.crt_file: /etc/siem-agent/client.crt
      tls.key_file: /etc/siem-agent/client.key
```
Start: `sudo systemctl enable --now fluent-bit` (point the service at this YAML file).

Notes:
- The service account needs to read the journal, audit log and client key.
- When the buffer reaches its limit, the **oldest data is dropped**. Size it from your measured volume.
- auditd writes several lines per action; the server joins them by serial number.
- A heartbeat proves the agent can reach the server, not that every input works. Also alert on sources that go quiet.

## 4. Windows

### Audit settings (elevated PowerShell)
```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```
Group Policy can override these. Command lines may contain secrets, so restrict who can read them. Subcategory names differ on non-English Windows.

### Certificate
Create the key and CSR with `openssl` (or a PowerShell installer you write), call `/v1/enroll`, and save the files under `C:\ProgramData\siem-agent\`. Restrict that folder to SYSTEM and Administrators.

### Fluent Bit input
```yaml
pipeline:
  inputs:
    - name: winevtlog
      tag: windows.eventlog
      channels: Security,System,Application,Microsoft-Windows-PowerShell/Operational
      db: C:\ProgramData\siem-agent\winevtlog.sqlite
      event_data_as_map: true
      storage.type: filesystem
```
Add `Microsoft-Windows-Sysmon/Operational` to `channels` if Sysmon is installed.

Use the `service`, heartbeat and output blocks from Linux, with Windows paths, `match: windows.eventlog` and `X-SIEM-Source windows.eventlog`. Install Fluent Bit as a Windows service. Before writing the parser, send output to `stdout` and save real sample records.

## 5. macOS

A helper writes the unified log to a file, which Fluent Bit tails.

```sh
#!/bin/sh
umask 077
mkdir -p /var/log/siem-agent
exec /usr/bin/log stream --style ndjson --info \
  --predicate 'process == "sshd" OR process == "sshd-session" OR process == "sudo" OR subsystem == "com.apple.securityd"' \
  >> /var/log/siem-agent/unified.ndjson
```
- Run it as a LaunchDaemon with `RunAtLoad` and `KeepAlive`.
- Fluent Bit: `tail` input on that file, tag `macos.unified`, same outputs.
- Rotate the file, restarting the helper afterwards, or it will fill the disk.
- Events during helper downtime are missed. Backfilling with `log show` is a later improvement.
- The predicate is a starting point. Some values appear as `<private>`.

## 6. Android (managed devices only)

1. Build a device policy controller app with a `DeviceAdminReceiver`.
2. On a freshly reset test device with no accounts: `adb shell dpm set-device-owner com.example.siem/.AdminReceiver`
3. Call `setSecurityLoggingEnabled(admin, true)`.
4. In `onSecurityLogsAvailable`, call `retrieveSecurityLogs(admin)`, save to a local queue, then upload with WorkManager.
5. Network logs (optional): `setNetworkLoggingEnabled`, then `retrieveNetworkLogs` from `onNetworkLogsAvailable`.
6. Keep the private key in Android Keystore.
7. For testing: `adb shell dpm force-security-logs`

Logs arrive in batches, so they are not real time. Unaffiliated users or profiles can pause logging. For production use QR or zero-touch provisioning rather than adb.

## 7. Verify and troubleshoot
Linux test: `logger "siem-test-123"`, then search for it in the Log Explorer.

| Problem | Check |
|---|---|
| TLS error | CA file, hostname, clock |
| 401 | Certificate expired or revoked |
| Nothing arrives | Service status, agent logs, firewall, file permissions |
| Windows 4688 has no command line | The registry setting above |
| Duplicates | Input `db` files being deleted on restart |

## 8. Uninstall
Revoke the device in the dashboard, stop the service, remove the agent and its keys, and undo audit settings you added.
