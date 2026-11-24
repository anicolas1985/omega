#requires -Version 7.0
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
  [Parameter(Mandatory)][string]$CAConfig,
  [Parameter(Mandatory)][string]$CertificatePem,
  [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$RequestId,
  [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
  [Parameter(Mandatory)][ValidateRange(0,6)][int]$Reason
)
$ErrorActionPreference = 'Stop'
$leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem([IO.File]::ReadAllText($CertificatePem))
if ($leaf.GetCertHashString('SHA256') -ne $ExpectedSha256) { throw 'Huella del certificado inesperada.' }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()+'.cer')
try {
    # Recuperar de esta CA el certificado identificado por el ID de solicitud antes de revocar.
    & certreq.exe -q -f -config $CAConfig -retrieve $RequestId $tmp
    if ($LASTEXITCODE -ne 0) { throw 'La CA no confirmó el certificado.' }
    $issued = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($tmp)
    if ($issued.GetCertHashString('SHA256') -ne $ExpectedSha256) { throw 'El certificado de la CA difiere.' }
    if ($PSCmdlet.ShouldProcess("$CAConfig / $ExpectedSha256", 'Revocar certificado')) {
        & certutil.exe -config $CAConfig -revoke $leaf.SerialNumber $Reason
        if ($LASTEXITCODE -ne 0) { throw 'AD CS rechazó la revocación.' }
    }
} finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
