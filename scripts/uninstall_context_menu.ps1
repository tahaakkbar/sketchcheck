# Removes "Check with SketchCheck" from the Windows Explorer right-click menu.
$regPath = "HKCU:\Software\Classes\*\shell\SketchCheck"
if (Test-Path $regPath) {
    Remove-Item -Path $regPath -Recurse -Force
    Write-Host "Removed 'Check with SketchCheck' from Explorer context menu." -ForegroundColor Green
} else {
    Write-Host "Context menu entry not found."
}
