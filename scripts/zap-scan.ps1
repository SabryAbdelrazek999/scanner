# -------------------------------
# ZAP Automated Scan Script (Auto Docker + Server Wait)
# -------------------------------

# Load environment variables from .env
if (Test-Path ".env") {
    Get-Content ".env" | ForEach-Object {
        if ($_ -match "^\s*([^#][^=]*)=(.*)$") {
            [System.Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
        }
    }
}

# Config: ZAP URL and targets
$zapUrl = $env:ZAP_API_URL
if (-not $zapUrl) { $zapUrl = "http://localhost:8080" }

$targets = @(
    $env:FRONTEND_URL,
    $env:BACKEND_URL
)

# Output folder for alerts
$outputFolder = "ZAP_Alerts"
if (-not (Test-Path $outputFolder)) { New-Item -ItemType Directory -Path $outputFolder }

# -------------------------------
# Function: Kill process using port
# -------------------------------
function Kill-Port($port) {
    try {
        $procs = netstat -aon | Select-String ":$port\s+" | ForEach-Object { ($_ -split '\s+')[-1] } | Select-Object -Unique
        foreach ($pid in $procs) {
            if ($pid -and $pid -ne 0) {
                Write-Host "⚠ Killing process $pid using port $port..."
                Stop-Process -Id $pid -Force
            }
        }
    } catch {
        Write-Host "⚠ Could not kill process on port $port"
    }
}

# -------------------------------
# Kill existing servers
# -------------------------------
Kill-Port 3001
Kill-Port 5173

# -------------------------------
# Function: Start server
# -------------------------------
function Start-Server($path, $command) {
    Write-Host "Starting server at $path..."
    Start-Process "cmd.exe" -ArgumentList "/c", "cd `"$path`" && $command" -WindowStyle Hidden
}

# -------------------------------
# Function: Wait for server to respond
# -------------------------------
function Wait-ForServer($url, $timeoutSec = 60) {
    $elapsed = 0
    $delay = 2
    while ($true) {
        try {
            $resp = Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                Write-Host "Server $url is ready!"
                break
            }
        } catch {
            # server not ready yet
        }
        Start-Sleep -Seconds $delay
        $elapsed += $delay
        if ($elapsed -ge $timeoutSec) {
            Write-Host "⚠ Timeout waiting for $url"
            break
        }
    }
}

# -------------------------------
# Start backend and frontend
# -------------------------------
Start-Server ".\backend" "pnpm run start"
Start-Server ".\frontend" "pnpm run dev"

# Wait for servers
foreach ($target in $targets) {
    if (-not $target) { continue }
    Wait-ForServer $target 60
}

# -------------------------------
# Check or start ZAP container
# -------------------------------
$containerExists = docker ps -a --filter "name=zap" --format "{{.Names}}"
if (-not $containerExists) {
    Write-Host "ZAP container not found. Pulling latest image..."
    docker pull owasp/zap2docker-stable
    Write-Host "Creating and starting ZAP container..."
    docker run -d --name zap -p 8080:8080 owasp/zap2docker-stable
    Start-Sleep -Seconds 20
} else {
    $containerRunning = docker ps --filter "name=zap" --format "{{.Names}}"
    if (-not $containerRunning) {
        Write-Host "Starting existing ZAP container..."
        docker start zap
        Start-Sleep -Seconds 20
    } else {
        Write-Host "ZAP is already running."
    }
}

# -------------------------------
# Function: Wait for scan completion
# -------------------------------
function Wait-ForCompletion($statusUrl) {
    do {
        Start-Sleep -Seconds 5
        try {
            $status = (Invoke-WebRequest $statusUrl -UseBasicParsing).Content | ConvertFrom-Json
            $progress = [int]$status.status
        } catch {
            $progress = 0
        }
        Write-Host "Progress: $progress%"
    } while ($progress -lt 100)
    Write-Host "✅ Completed!"
}

# -------------------------------
# Loop through targets via ZAP proxy
# -------------------------------
foreach ($target in $targets) {
    if (-not $target) { continue }

    Write-Host "`n--- Scanning $target ---`n"

    # Extract base URL (scheme + host) for ZAP operations
    $targetUri = [System.Uri]$target
    $baseUrl = "$($targetUri.Scheme)://$($targetUri.Host)"
    if ($targetUri.Port -ne -1 -and (($targetUri.Scheme -eq "http" -and $targetUri.Port -ne 80) -or ($targetUri.Scheme -eq "https" -and $targetUri.Port -ne 443))) {
        $baseUrl += ":$($targetUri.Port)"
    }
    $encodedTarget = [uri]::EscapeDataString($target)
    $encodedBaseUrl = [uri]::EscapeDataString($baseUrl)

    # Access URL via proxy to ensure it is in ZAP site tree
    $accessUrl = "$zapUrl/JSON/core/action/accessUrl/?url=$encodedBaseUrl"
    try {
        Invoke-WebRequest $accessUrl -UseBasicParsing | Out-Null
        Write-Host "Base URL added to ZAP site tree"
    } catch {
        Write-Host "⚠ Warning: Could not access URL via proxy (may already be in tree)"
    }
    Start-Sleep -Seconds 3

    # 1. Spider - use full URL
    $spiderUrl = "$zapUrl/JSON/spider/action/scan/?url=$encodedTarget&maxChildren=50&recurse=true"
    try {
        $spiderResponse = (Invoke-WebRequest $spiderUrl -UseBasicParsing).Content | ConvertFrom-Json
        $spiderId = $spiderResponse.scan
        $spiderStatusUrl = "$zapUrl/JSON/spider/view/status/?scanId=$spiderId"

        Write-Host "Starting spider..."
        Wait-ForCompletion $spiderStatusUrl
    } catch {
        Write-Host "⚠ Error starting spider: $_"
        continue
    }

    # 2. Active scan - use base URL
    $ascanUrl = "$zapUrl/JSON/ascan/action/scan/?url=$encodedBaseUrl"
    try {
        $ascanResponse = (Invoke-WebRequest $ascanUrl -UseBasicParsing).Content | ConvertFrom-Json
        $ascanId = $ascanResponse.scan
        $ascanStatusUrl = "$zapUrl/JSON/ascan/view/status/?scanId=$ascanId"

        Write-Host "Starting active scan..."
        Wait-ForCompletion $ascanStatusUrl
    } catch {
        Write-Host "⚠ Error starting active scan: $_"
        Write-Host "Continuing to save alerts..."
    }

    # 3. Save alerts - use base URL
    $alertsUrl = "$zapUrl/JSON/core/view/alerts/?baseurl=$encodedBaseUrl"
    try {
        $alerts = Invoke-WebRequest $alertsUrl -UseBasicParsing
        $targetSafe = $target -replace "[:/]", "_"
        $outputFile = "$outputFolder/alerts_$targetSafe.json"
        $alerts.Content | Out-File -Encoding UTF8 $outputFile
        Write-Host "✅ Alerts saved to $outputFile"
    } catch {
        Write-Host "⚠ Error saving alerts: $_"
    }
}

Write-Host "🎉 All scans completed!"
