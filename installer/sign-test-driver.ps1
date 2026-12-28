<#
.SYNOPSIS
  Gera npcap.cat (Inf2Cat) e assina npcap.sys / npcap.cat (e opcionalmente npcap-rust-setup.exe)
  com um certificado de TESTE autoassinado para laboratório (requer Windows 11 em Test Signing Mode).

.NOTES
  NÃO altera BCD, Secure Boot nem repositórios de confiança do sistema automaticamente.
  Para confiar no certificado em uma VM/PC de laboratório, importe o arquivo .cer manualmente
  em LocalMachine\Root e LocalMachine\TrustedPublisher (ou passe -TrustCert em PowerShell Admin).
#>
[CmdletBinding()]
param(
    [string]$DriverDir = "",
    [string]$CertSubject = "CN=Npcap-Rust Test Driver (DEV ONLY)",
    [string]$OutCert = "",
    [string]$TargetOs = "10_CO_X64,10_NI_X64,10_GE_X64",
    [switch]$SignSetup,
    [switch]$TrustCert
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($DriverDir)) {
    $DriverDir = Join-Path $Root "dist\windows11-x64"
}
if ([string]::IsNullOrWhiteSpace($OutCert)) {
    $OutCert = Join-Path $Root "dist\certs\npcap-rust-test.cer"
}

$WdkBin = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0"
$Inf2Cat = Join-Path $WdkBin "x86\Inf2Cat.exe"
$SignTool = Join-Path $WdkBin "x64\signtool.exe"

if (-not (Test-Path $Inf2Cat)) { throw "Inf2Cat.exe não encontrado em: $Inf2Cat" }
if (-not (Test-Path $SignTool)) { throw "signtool.exe não encontrado em: $SignTool" }
if (-not (Test-Path (Join-Path $DriverDir "npcap.sys"))) { throw "npcap.sys não encontrado em: $DriverDir" }
if (-not (Test-Path (Join-Path $DriverDir "npcap.inf"))) { throw "npcap.inf não encontrado em: $DriverDir" }

# 1. Reutilizar ou criar certificado de assinatura de código de teste em CurrentUser\My
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $CertSubject -and $_.HasPrivateKey } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {
    Write-Host "[1/4] Criando certificado de TESTE: $CertSubject"
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $CertSubject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddYears(2)
} else {
    Write-Host "[1/4] Reutilizando certificado existente: $($cert.Thumbprint)"
}

$certDir = Split-Path -Parent $OutCert
New-Item -ItemType Directory -Force -Path $certDir | Out-Null
Export-Certificate -Cert $cert -FilePath $OutCert -Force | Out-Null
Write-Host "  Certificado público exportado em: $OutCert"

if ($TrustCert) {
    Write-Host "  Importando certificado em LocalMachine\Root e TrustedPublisher (requer Admin)..."
    Import-Certificate -FilePath $OutCert -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $OutCert -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
}

# 2. Assinar npcap.sys ANTES de gerar o catálogo
Write-Host "[2/4] Assinando npcap.sys (SHA-256)..."
$sysPath = Join-Path $DriverDir "npcap.sys"
& $SignTool sign /v /fd SHA256 /sha1 $cert.Thumbprint $sysPath
if ($LASTEXITCODE -ne 0) { throw "signtool falhou ao assinar npcap.sys" }

# 3. Gerar npcap.cat em staging local NTFS (WSL ext4 é case-sensitive e Inf2Cat converte nomes para minúsculas)
Write-Host "[3/4] Gerando npcap.cat com Inf2Cat ($TargetOs)..."
$staging = Join-Path $env:TEMP "npcap-rust-inf2cat"
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory -Force -Path $staging | Out-Null
try {
    Copy-Item (Join-Path $DriverDir "npcap.sys") (Join-Path $staging "npcap.sys") -Force
    Copy-Item (Join-Path $DriverDir "npcap.inf") (Join-Path $staging "npcap.inf") -Force
    if (Test-Path (Join-Path $DriverDir "npcap_wfp.inf")) {
        Copy-Item (Join-Path $DriverDir "npcap_wfp.inf") (Join-Path $staging "npcap_wfp.inf") -Force
    }
    & $Inf2Cat /driver:"$staging" /os:$TargetOs /verbose
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat falhou ao gerar npcap.cat" }

    $stagedCat = Join-Path $staging "npcap.cat"
    if (-not (Test-Path $stagedCat)) { throw "npcap.cat não foi gerado em: $staging" }
    Copy-Item $stagedCat (Join-Path $DriverDir "npcap.cat") -Force
} finally {
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
}

$catPath = Join-Path $DriverDir "npcap.cat"
if (-not (Test-Path $catPath)) { throw "npcap.cat não encontrado em: $DriverDir" }

# 4. Assinar npcap.cat (e opcionalmente npcap-rust-setup.exe)
Write-Host "[4/4] Assinando npcap.cat (SHA-256)..."
& $SignTool sign /v /fd SHA256 /sha1 $cert.Thumbprint $catPath
if ($LASTEXITCODE -ne 0) { throw "signtool falhou ao assinar npcap.cat" }

if ($SignSetup) {
    $setupPath = Join-Path $Root "dist\npcap-rust-setup.exe"
    if (Test-Path $setupPath) {
        Write-Host "  Assinando $setupPath..."
        & $SignTool sign /v /fd SHA256 /sha1 $cert.Thumbprint $setupPath
        if ($LASTEXITCODE -ne 0) { throw "signtool falhou ao assinar npcap-rust-setup.exe" }
    }
}

Write-Host ""
Write-Host "Concluído! Próximos passos manuais em ambiente de TESTE (Windows 11):"
Write-Host "  1. Importar '$OutCert' em LocalMachine\Root e LocalMachine\TrustedPublisher (ou rodar com -TrustCert)."
Write-Host "  2. Desativar Secure Boot na UEFI (se ativo) e executar: bcdedit /set testsigning on (e reiniciar)."
Write-Host "  3. Instalar o driver assinado: pnputil /add-driver `"$DriverDir\npcap.inf`" /install"
