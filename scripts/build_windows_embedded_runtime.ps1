param([string]$Output = "bundledruntime/payload/windows-amd64.zip", [string]$PythonVersion = "3.14.10")
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Download and package during the trusted Windows build, never on user machines.
$workspace = (Get-Location).Path
$staging = Join-Path $workspace "build/windows-embedded-runtime"
$payload = Join-Path $staging "runtime"
$pythonPath = Join-Path $payload "python"
$sitePackages = Join-Path $pythonPath "Lib/site-packages"
$browserPath = Join-Path $payload "browsers"
$archive = Join-Path $staging "python-embed.zip"
if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
New-Item -ItemType Directory -Force -Path $sitePackages, $browserPath | Out-Null

$pythonURL = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip"
Write-Host "Fetching official CPython $PythonVersion Windows x64 embeddable distribution"
Invoke-WebRequest -Uri $pythonURL -OutFile $archive -MaximumRedirection 5
Expand-Archive -LiteralPath $archive -DestinationPath $pythonPath -Force
$interpreter = Join-Path $pythonPath "python.exe"
if (-not (Test-Path -LiteralPath $interpreter)) { throw "CPython embeddable executable missing" }
$signature = Get-AuthenticodeSignature -LiteralPath $interpreter
if ($signature.Status -ne 'Valid') { throw "Downloaded Python interpreter has no valid Authenticode signature" }

# CPython embeddable distribution uses an isolated path file and no pip.
$pth = Join-Path $pythonPath "python314._pth"
@("python314.zip", ".", "Lib\site-packages", "import site") | Set-Content -LiteralPath $pth -Encoding ascii
$env:PIP_DISABLE_PIP_VERSION_CHECK = "1"
python -m pip install --only-binary=:all: --no-compile --disable-pip-version-check --target $sitePackages "playwright==1.65.2" "cryptography==50.0.2"
if ($LASTEXITCODE -ne 0) { throw "Windows Playwright/cryptography dependency installation failed" }

$env:PYTHONPATH = $sitePackages
$env:PLAYWRIGHT_BROWSERS_PATH = $browserPath
python -m playwright install chromium
if ($LASTEXITCODE -ne 0) { throw "Bundled Windows Chromium download failed" }
Remove-Item Env:PYTHONPATH
& $interpreter -c "import playwright, playwright.sync_api, cryptography, greenlet, pyee"
if ($LASTEXITCODE -ne 0) { throw "Embeddable Python cannot import dependencies" }

$chromiumExe = @(Get-ChildItem -LiteralPath $browserPath -Recurse -File -Filter "chrome.exe" | Where-Object { $_.FullName -match "chromium-[0-9]+" })
if ($chromiumExe.Count -lt 1) { throw "Playwright Chromium executable absent" }
Copy-Item -LiteralPath (Join-Path $workspace "skills") -Destination (Join-Path $payload "skills") -Recurse
if (-not (Test-Path -LiteralPath (Join-Path $payload "skills/authenticated-browser-engine/scripts/crawl.py"))) { throw "Browser skill missing" }

$target = Join-Path $workspace $Output
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
Compress-Archive -Path (Join-Path $payload "*") -DestinationPath $target -CompressionLevel Optimal
if (-not (Test-Path -LiteralPath $target)) { throw "Embedded runtime ZIP not generated" }
$size = (Get-Item -LiteralPath $target).Length
Write-Host "Packed Python, Playwright, Chromium and skills: $size bytes"
if ($size -lt 30000000 -or $size -gt 1700000000) { throw "Unreasonable bundled runtime size" }
Write-Host "Embedded payload SHA256: $((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash)"
