$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$SecretDir = Join-Path $PSScriptRoot 'secrets'
$Image = 'eclipse-mosquitto:2.0.22'
New-Item -ItemType Directory -Force -Path $SecretDir | Out-Null

function New-LabPassword {
    $bytes = [byte[]]::new(24)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','A').Replace('/','B')
}

$plugPassword = New-LabPassword
$loadPassword = New-LabPassword
[System.IO.File]::WriteAllText((Join-Path $SecretDir 'plug_password'), $plugPassword)
[System.IO.File]::WriteAllText((Join-Path $SecretDir 'load_password'), $loadPassword)

$passwordFile = Join-Path $SecretDir 'password_file'
if (Test-Path $passwordFile) { Remove-Item -LiteralPath $passwordFile -Force }
docker run --rm -v "${SecretDir}:/out" $Image mosquitto_passwd -b -c /out/password_file plug-01 $plugPassword | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to create the isolated SC07 broker password file.' }
docker run --rm -v "${SecretDir}:/out" $Image mosquitto_passwd -b /out/password_file sc07-load $loadPassword | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to add the isolated SC07 load identity.' }
docker run --rm -v "${SecretDir}:/out" $Image chmod 644 /out/password_file | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to set readable permissions on the hashed SC07 password file.' }

Write-Output 'SC07 private credentials prepared. They are stored under infrastructure/sc07/secrets and are not printed.'
