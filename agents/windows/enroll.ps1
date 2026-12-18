#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Token,
    [string]$IngestHost = "ingest.siem.example",
    [int]$IngestPort = 8443,
    [string]$CaCertPath = ".\ca.crt",
    [string]$AgentDir = "C:\ProgramData\siem-agent",
    [switch]$SkipAuditPolicy
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $Token) {
    $sec = Read-Host -Prompt "Enrolment token" -AsSecureString
    $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $Token = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
}

if ([string]::IsNullOrWhiteSpace($Token)) {
    throw "Enrolment token is required."
}
if (-not (Test-Path -LiteralPath $CaCertPath)) {
    throw "CA certificate not found at $CaCertPath"
}

if (-not $SkipAuditPolicy) {
    auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:"User Account Management" /success:enable | Out-Null
    auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
    auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
    auditpol /set /subcategory:"Other Object Access Events" /success:enable | Out-Null
    reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
}

New-Item -ItemType Directory -Path $AgentDir -Force | Out-Null

# Restrict directory ACL to SYSTEM and Administrators only
$acl = Get-Acl -LiteralPath $AgentDir
$acl.SetAccessRuleProtection($true, $false)
$acl.Access | ForEach-Object { $null = $acl.RemoveAccessRule($_) }
foreach ($identity in @("NT AUTHORITY\SYSTEM", "BUILTIN\Administrators")) {
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $identity, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
    )
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $AgentDir -AclObject $acl

$destCa = Join-Path $AgentDir "ca.crt"
$keyPath = Join-Path $AgentDir "client.key"
$csrPath = Join-Path $AgentDir "client.csr"
$crtPath = Join-Path $AgentDir "client.crt"
Copy-Item -LiteralPath $CaCertPath -Destination $destCa -Force

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if ($openssl) {
    & $openssl.Source req -new -newkey rsa:3072 -nodes -subj "/CN=pending" -keyout $keyPath -out $csrPath
    if ($LASTEXITCODE -ne 0) {
        throw "openssl CSR generation failed."
    }
    $csrPem = [System.IO.File]::ReadAllText($csrPath)
} else {
    # RSA.Create and ExportPkcs8PrivateKey do not work on Windows PowerShell 5.1; CNG works everywhere.
    $keyParams = [System.Security.Cryptography.CngKeyCreationParameters]::new()
    $keyParams.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $keyParams.Parameters.Add([System.Security.Cryptography.CngProperty]::new(
        "Length", [BitConverter]::GetBytes(3072), [System.Security.Cryptography.CngPropertyOptions]::None))
    $cngKey = [System.Security.Cryptography.CngKey]::Create(
        [System.Security.Cryptography.CngAlgorithm]::Rsa, $null, $keyParams)
    $rsa = [System.Security.Cryptography.RSACng]::new($cngKey)
    try {
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=pending",
            $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $csrBytes = $req.CreateSigningRequest()
        $csrB64 = [Convert]::ToBase64String($csrBytes, [System.Base64FormattingOptions]::InsertLineBreaks)
        $csrPem = "-----BEGIN CERTIFICATE REQUEST-----`n$csrB64`n-----END CERTIFICATE REQUEST-----`n"

        $keyBytes = $cngKey.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
        $keyB64 = [Convert]::ToBase64String($keyBytes, [System.Base64FormattingOptions]::InsertLineBreaks)
        $keyPem = "-----BEGIN PRIVATE KEY-----`n$keyB64`n-----END PRIVATE KEY-----`n"
        [System.IO.File]::WriteAllText($keyPath, $keyPem, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText($csrPath, $csrPem, [System.Text.UTF8Encoding]::new($false))
    } finally {
        $rsa.Dispose()
        $cngKey.Dispose()
    }
}

$payload = @{
    token    = $Token
    csr      = $csrPem
    hostname = $env:COMPUTERNAME
    os       = "windows"
} | ConvertTo-Json -Compress

# curl.exe ships with Windows 10 1803+ and checks both the CA and the host name.
# The internal CA publishes no revocation list, so Schannel's revocation lookup is turned off.
$curl = Join-Path $env:SystemRoot "System32\curl.exe"
if (-not (Test-Path -LiteralPath $curl)) {
    throw "curl.exe not found. Windows 10 1803 or later is required."
}
$enrollUri = "https://${IngestHost}:${IngestPort}/v1/enroll"
$requestPath = Join-Path $AgentDir "enroll-request.json"
$responsePath = Join-Path $AgentDir "enroll-response.json"
try {
    # Pass the token through a file in the restricted folder, not the visible command line.
    [System.IO.File]::WriteAllText($requestPath, $payload, [System.Text.UTF8Encoding]::new($false))
    $status = & $curl --silent --show-error --ssl-no-revoke --cacert $destCa `
        --header "Content-Type: application/json" --data-binary "@$requestPath" `
        --output $responsePath --write-out "%{http_code}" $enrollUri
    if ($LASTEXITCODE -ne 0) {
        throw "Could not connect securely to $enrollUri (curl exit code $LASTEXITCODE)."
    }
    $body = [System.IO.File]::ReadAllText($responsePath)
    if ($status -notmatch "^2") {
        throw "Enrolment failed ($status): $body"
    }
    $parsed = $body | ConvertFrom-Json
    [System.IO.File]::WriteAllText($crtPath, $parsed.certificate, [System.Text.UTF8Encoding]::new($false))
} finally {
    Remove-Item -LiteralPath $requestPath, $responsePath, $csrPath -Force -ErrorAction SilentlyContinue
}

Write-Output "Enrolled device $($parsed.device_id)."
