param(
    [string]$Exe = "dist\RUSecurity.exe",
    [string]$Pfx = $env:RUSECURITY_PFX,
    [string]$Password = $env:RUSECURITY_PFX_PASSWORD,
    [string]$TimestampServer = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
if (-not $Pfx -or -not (Test-Path -LiteralPath $Pfx)) {
    throw "Укажите PFX-файл сертификата: -Pfx <path> или переменную RUSECURITY_PFX."
}
if (-not (Test-Path -LiteralPath $Exe)) {
    throw "Не найден exe: $Exe"
}
$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
}
if (-not $signtool) {
    throw "signtool.exe не найден. Установите Windows SDK."
}
$signToolPath = if ($signtool.PSObject.Properties['Source']) {
    $signtool.Source
} else {
    $signtool.FullName
}
& $signToolPath sign /fd SHA256 /f $Pfx /p $Password `
    /tr $TimestampServer /td SHA256 $Exe
if ($LASTEXITCODE -ne 0) {
    throw "signtool завершился с кодом $LASTEXITCODE"
}
$hash = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLower()
$sumFile = Join-Path (Split-Path -Parent $Exe) "SHA256SUMS.txt"
"$hash *$(Split-Path -Leaf $Exe)" | Set-Content -LiteralPath $sumFile -Encoding ascii
Write-Output "Signed: $Exe"
Write-Output "SHA-256: $hash"
