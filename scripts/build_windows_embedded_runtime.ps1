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
# Official Python.org release checksum (Python 3.14.10, Windows amd64
# embeddable distribution). Refuse CDN corruption or dependency substitution.
if ($PythonVersion -ne "3.14.10") { throw "CPython version is not independently pinned" }
$expectedPythonArchiveHash = "90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159"
$actualPythonArchiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualPythonArchiveHash -ne $expectedPythonArchiveHash) {
    throw "Python 3.14.10 embeddable release SHA-256 mismatch"
}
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
# Bundle the native Playwright MCP runtime as well. ARTEX's seeded
# browser MCP expects the playwright-mcp command; users must not need Node,
# npm, npx or a package-registry download after installation.
$nodeSource = (Get-Command node.exe -ErrorAction Stop).Source
$nodeDir = Join-Path $payload "node"
$mcpDir = Join-Path $payload "mcp"
$binDir = Join-Path $payload "bin"
New-Item -ItemType Directory -Force -Path $nodeDir, $mcpDir, $binDir | Out-Null
Copy-Item -LiteralPath $nodeSource -Destination (Join-Path $nodeDir "node.exe")
npm install --prefix $mcpDir --save-exact --ignore-scripts --no-audit --no-fund "@playwright/mcp@0.0.86"
if ($LASTEXITCODE -ne 0) { throw "Pinned Playwright MCP package installation failed" }
if (-not (Test-Path -LiteralPath (Join-Path $mcpDir "node_modules/@playwright/mcp/cli.js"))) { throw "Playwright MCP CLI missing" }
$wrapper = Join-Path $binDir "playwright-mcp.cmd"
@('@echo off', '"%~dp0..\node\node.exe" "%~dp0..\mcp\node_modules\@playwright\mcp\cli.js" %*') | Set-Content -LiteralPath $wrapper -Encoding ascii
& (Join-Path $nodeDir "node.exe") --version
if ($LASTEXITCODE -ne 0) { throw "Bundled Node executable cannot start" }

Copy-Item -LiteralPath (Join-Path $workspace "skills") -Destination (Join-Path $payload "skills") -Recurse
# Generate a tamper-evident dependency inventory included *inside* the
# compiled Go archive. ARTEX checks it against the embedded bytes on startup.
$chromiumMain = @($chromiumExe | Where-Object { $_.FullName -match '[\\/]chrome-win64[\\/]chrome.exe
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
 })
if ($chromiumMain.Count -ne 1) { throw "Expected exactly one full Chromium executable" }
$nodeVersion = (& (Join-Path $nodeDir "node.exe") --version).Trim()
$pythonHash = (Get-FileHash -LiteralPath $interpreter -Algorithm SHA256).Hash.ToLowerInvariant()
$nodeHash = (Get-FileHash -LiteralPath (Join-Path $nodeDir "node.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
$browserHash = (Get-FileHash -LiteralPath $chromiumMain[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    schema = 1
    platform = "windows-amd64"
    python = $PythonVersion
    playwright_python = "1.65.2"
    cryptography = "50.0.2"
    node = $nodeVersion
    playwright_mcp = "0.0.86"
    python_exe_sha256 = $pythonHash
    node_exe_sha256 = $nodeHash
    chromium_exe_sha256 = $browserHash
}
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $payload "runtime-manifest.json") -Encoding utf8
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
