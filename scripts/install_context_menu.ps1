# Adds "Check with SketchCheck" to the Windows Explorer right-click menu (current user, no admin required).
$ErrorActionPreference = "Stop"

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$python = (Get-Command python -ErrorAction Stop).Source
$regPath = "HKCU:\Software\Classes\*\shell\SketchCheck"
$cmdPath = "$regPath\command"

New-Item -Path $cmdPath -Force | Out-Null
Set-ItemProperty -Path $regPath -Name "(Default)" -Value "Check with SketchCheck"
Set-ItemProperty -Path $regPath -Name "Icon" -Value "$python,0"

$command = "powershell.exe -NoExit -Command `"& '$python' -m sketchcheck scan '%1'`""
Set-ItemProperty -Path $cmdPath -Name "(Default)" -Value $command

Write-Host "Installed right-click menu: 'Check with SketchCheck'." -ForegroundColor Green
Write-Host "Note: Make sure SketchCheck is installed via 'pip install -e $repoRoot' or PYTHONPATH is set."
