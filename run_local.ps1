param(
    [int]$Port = 8515,
    [switch]$Install
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if ($Install) {
    python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        throw "Dependency installation failed."
    }
}

python -c "import streamlit, pandas, fitz, openpyxl" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing missing project dependencies..." -ForegroundColor Yellow
    python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        throw "Dependency installation failed."
    }
}

$tesseractPath = "C:\Program Files\Tesseract-OCR\tesseract.exe"
if ((Test-Path -LiteralPath $tesseractPath) -and -not $env:TESSERACT_CMD) {
    $env:TESSERACT_CMD = $tesseractPath
}

if (-not $env:APP_PASSWORD) {
    $passwordBytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Fill($passwordBytes)
    $env:APP_PASSWORD = [Convert]::ToBase64String($passwordBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    Write-Host "Temporary local password: $env:APP_PASSWORD" -ForegroundColor Cyan
}

$selectedPort = $Port
while ($selectedPort -le ($Port + 100)) {
    $listener = Get-NetTCPConnection -LocalPort $selectedPort -State Listen -ErrorAction SilentlyContinue
    if (-not $listener) {
        break
    }
    $selectedPort++
}

if ($selectedPort -gt ($Port + 100)) {
    throw "No free local port was found between $Port and $($Port + 100)."
}

if ($selectedPort -ne $Port) {
    Write-Host "Port $Port is busy. Using port $selectedPort instead." -ForegroundColor Yellow
}

Write-Host "Opening AegisScope at http://localhost:$selectedPort" -ForegroundColor Green
python -m streamlit run app.py --server.port=$selectedPort
