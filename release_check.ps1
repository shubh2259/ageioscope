param(
    [switch]$Strict
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

function Invoke-PythonCheck {
    param(
        [string]$Name,
        [string[]]$Arguments
    )

    Write-Host "`n== $Name ==" -ForegroundColor Cyan
    & python @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Name failed with exit code $LASTEXITCODE."
    }
}

if ($Strict -and -not $env:APP_PASSWORD -and $env:TRUST_PROXY_AUTH -ne "1") {
    throw "Configure company proxy SSO (TRUST_PROXY_AUTH=1) or set a strong APP_PASSWORD before running the strict gate."
}

if (-not $env:APP_PASSWORD) {
    $env:APP_PASSWORD = "local-release-check-only-$(Get-Random)-$(Get-Random)"
    Write-Host "Using a temporary password for this local validation run." -ForegroundColor Yellow
}

if ((Test-Path -LiteralPath "C:\Program Files\Tesseract-OCR\tesseract.exe") -and -not $env:TESSERACT_CMD) {
    $env:TESSERACT_CMD = "C:\Program Files\Tesseract-OCR\tesseract.exe"
}

Invoke-PythonCheck "Unit and integration tests" @("-m", "unittest", "discover", "-s", "tests", "-v")
Invoke-PythonCheck "Python compilation" @(
    "-m", "py_compile",
    "app.py",
    "ranker.py",
    "security_hardware_ranker.py",
    "extract_requirement_pdf.py",
    "scm_boq_builder.py",
    "scm_rag.py",
    "rfp_summary_pdf.py",
    "catalog_trust.py",
    "catalog_sqlite.py",
    "catalog_refresh.py",
    "official_source_audit.py",
    "mnc_readiness_audit.py",
    "security_controls.py",
    "governance.py",
    "audit_log.py",
    "auth.py",
    "retention_cleanup.py"
)
Invoke-PythonCheck "Dependency consistency" @("-m", "pip", "check")
Invoke-PythonCheck "Application health check" @("healthcheck.py")
Invoke-PythonCheck "Catalog integrity audit" @("catalog_verifier.py")
Invoke-PythonCheck "MNC artifact and recommendation audit" @("mnc_readiness_audit.py")

$deploymentArguments = @("deployment_checks.py")
if ($Strict) {
    $deploymentArguments += "--strict"
}
Invoke-PythonCheck "Deployment readiness" $deploymentArguments

if ($Strict) {
    Invoke-PythonCheck "Trusted official-source evidence" @("official_source_audit.py", "--strict")
    Invoke-PythonCheck "Strict MNC readiness" @("mnc_readiness_audit.py", "--strict")
}

if ($Strict) {
    Write-Host "`nStrict MNC release gate passed." -ForegroundColor Green
} else {
    Write-Host "`nControlled-pilot checks passed. Run with -Strict for the MNC production gate." -ForegroundColor Yellow
}
