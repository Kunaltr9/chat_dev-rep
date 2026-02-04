# Security Analytics Dashboard Launcher
# This script starts both the backend API and frontend dashboard

Write-Host "🛡️  Security Analytics Dashboard" -ForegroundColor Cyan
Write-Host "================================" -ForegroundColor Cyan
Write-Host ""

# Check if API key is set
if (-not $env:GROQ_API_KEY) {
    Write-Host "⚠️  GROQ_API_KEY not set in environment" -ForegroundColor Yellow
    Write-Host "Please enter your Groq API key:" -ForegroundColor White
    $apiKey = Read-Host "Enter your Groq API key" -AsSecureString
    $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($apiKey)
    $plainApiKey = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
    $env:GROQ_API_KEY = $plainApiKey
    Write-Host "✅ API key set for this session" -ForegroundColor Green
    Write-Host ""
}

Write-Host "🚀 Starting Security Analytics Dashboard..." -ForegroundColor Green
Write-Host ""

# Start backend API in background
Write-Host "📡 Starting Backend API Server on http://127.0.0.1:5000" -ForegroundColor Cyan
$backendProcess = Start-Process -FilePath "python" -ArgumentList "api_server.py" -PassThru -NoNewWindow
Write-Host "✅ Backend API started (PID: $($backendProcess.Id))" -ForegroundColor Green

# Wait for API to be ready
Write-Host "⏳ Waiting for API to be ready..." -ForegroundColor Yellow
Start-Sleep -Seconds 3

# Start frontend development server
Write-Host ""
Write-Host "🎨 Starting Frontend Dashboard on http://127.0.0.1:5173" -ForegroundColor Cyan
Write-Host ""

# Navigate to frontend directory if using Vite
$frontendPath = ".\frontend\watermark-security-chatbot"
if (Test-Path $frontendPath) {
    Push-Location $frontendPath
    npm run dev
    Pop-Location
} else {
    Write-Host "ℹ️  Frontend build files are in ./frontend/watermark-security-chatbot" -ForegroundColor Yellow
    Write-Host "Run 'npm run dev' in that directory separately" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "📊 Dashboard will open when frontend is ready" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "⏹️  Press Ctrl+C to stop the application" -ForegroundColor Yellow
