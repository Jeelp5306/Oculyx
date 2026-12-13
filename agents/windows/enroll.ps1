#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Token,
    [string]$IngestHost = "ingest.siem.example",
    [int]$IngestPort = 443,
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
    $csrPem = Get-Content -LiteralPath $csrPath -Raw
} else {
    $rsa = [System.Security.Cryptography.RSA]::Create(3072)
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

        $keyBytes = $rsa.ExportPkcs8PrivateKey()
        $keyB64 = [Convert]::ToBase64String($keyBytes, [System.Base64FormattingOptions]::InsertLineBreaks)
        $keyPem = "-----BEGIN PRIVATE KEY-----`n$keyB64`n-----END PRIVATE KEY-----`n"
        [System.IO.File]::WriteAllText($keyPath, $keyPem, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText($csrPath, $csrPem, [System.Text.UTF8Encoding]::new($false))
    } finally {
        $rsa.Dispose()
    }
}

$payload = @{
    token    = $Token
    csr      = $csrPem
    hostname = $env:COMPUTERNAME
    os       = "windows"
} | ConvertTo-Json -Compress

$caCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path $destCa).Path)
$enrollUri = "https://${IngestHost}:${IngestPort}/v1/enroll"

$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.ServerCertificateCustomValidationCallback = {
    param($sender, $cert, $chain, $errors)
    if ($errors -eq [System.Net.Security.SslPolicyErrors]::None) { return $true }
    $customChain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    $customChain.ChainPolicy.ExtraStore.Add($caCert) | Out-Null
    $customChain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
    $customChain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    if (-not $customChain.Build([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert))) {
        return $false
    }
    $root = $customChain.ChainElements[$customChain.ChainElements.Count - 1].Certificate
    return $root.Thumbprint -eq $caCert.Thumbprint
}

$http = [System.Net.Http.HttpClient]::new($handler)
try {
    $content = [System.Net.Http.StringContent]::new($payload, [System.Text.Encoding]::UTF8, "application/json")
    $response = $http.PostAsync($enrollUri, $content).GetAwaiter().GetResult()
    $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    if (-not $response.IsSuccessStatusCode) {
        throw "Enrolment failed ($($response.StatusCode)): $body"
    }
    $parsed = $body | ConvertFrom-Json
    [System.IO.File]::WriteAllText($crtPath, $parsed.certificate, [System.Text.UTF8Encoding]::new($false))
} finally {
    $http.Dispose()
    $handler.Dispose()
    Remove-Item -LiteralPath $csrPath -Force -ErrorAction SilentlyContinue
}

Write-Output "Enrolled device $($parsed.device_id)."
