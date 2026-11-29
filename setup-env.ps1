
$ErrorActionPreference = "Stop"

$projectRoot = $PSScriptRoot
$jdkPath = "C:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot"
$codeqlPath = "C:\tools\codeql"
$venvPath = Join-Path $projectRoot ".venv"

# Validar arquivos necessários
$requiredFiles = @(
    "$jdkPath\bin\java.exe",
    "$jdkPath\bin\javac.exe",
    "$codeqlPath\codeql.exe",
    "$venvPath\Scripts\Activate.ps1"
)

foreach ($file in $requiredFiles) {
    if (-not (Test-Path $file)) {
        throw "Arquivo nao encontrado: $file"
    }
}

# Ativar ambiente virtual primeiro
. "$venvPath\Scripts\Activate.ps1"

# Configurar Java e CodeQL depois
$env:JAVA_HOME = $jdkPath

$env:Path = "$jdkPath\bin;$codeqlPath;$env:Path"

# Acessar raiz do projeto
Set-Location $projectRoot

Write-Host "`n=== Ambiente experimental ===" -ForegroundColor Cyan

Write-Host "`nPython:"
python --version

Write-Host "`nJava:"
javac -version

Write-Host "`nSemgrep:"
semgrep --version

Write-Host "`nCodeQL:"
codeql version

Write-Host "`nCodex:"
codex --version

Write-Host "`nAntigravity:"
agy --version

Write-Host "`nAmbiente configurado." -ForegroundColor Green
