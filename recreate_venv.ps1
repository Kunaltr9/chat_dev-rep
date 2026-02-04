# Script to recreate venv with Python 3.12 for RAG compatibility

Write-Host "🗑️  Removing old Python 3.14 venv..." -ForegroundColor Yellow
Remove-Item -Recurse -Force .venv -ErrorAction SilentlyContinue

Write-Host "✨ Creating new venv with Python 3.12..." -ForegroundColor Cyan
py -3.12 -m venv .venv

Write-Host "📦 Activating venv and installing dependencies..." -ForegroundColor Cyan
& .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

Write-Host "✅ Done! RAG dependencies should now work." -ForegroundColor Green
Write-Host "Run: python appp.py" -ForegroundColor Yellow
