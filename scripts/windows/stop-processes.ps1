# Stop Ragnar-Rocket and only the sing-box.exe copies it started, clear its
# per-run engine folders, and remove the app's stale Wintun adapter.
# Run elevated (the installer and uninstaller call it from an elevated context).
param(
    [string]$AdapterId = 'SWD\WINTUN\{47a85a79-73ba-3f43-4299-94f4ea33c357}'
)
$ErrorActionPreference = 'SilentlyContinue'

Get-Process -Name 'Ragnar-Rocket' | Stop-Process -Force

# sing-box.exe runs from a Ragnar-Rocket-* folder under %LOCALAPPDATA%.
# Other VPNs' sing-box.exe copies must never be stopped.
$root = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Ragnar-Rocket-'))
Get-CimInstance Win32_Process -Filter "Name='sing-box.exe'" | Where-Object {
    $_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath).StartsWith($root, [StringComparison]::OrdinalIgnoreCase)
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep -Milliseconds 500

# Remove only this app's own Wintun device (deterministic GUID from the
# interface name "Ragnar-Rocket"); an absent device is reported and ignored.
& "$env:SystemRoot\System32\pnputil.exe" /remove-device $AdapterId | Out-Null
Start-Sleep -Milliseconds 300

# Engine copies are extracted to a fresh folder on each launch.
Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Directory -Filter 'Ragnar-Rocket-*' |
    Where-Object { $_.FullName.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) } |
    Remove-Item -Recurse -Force
