$names = @('MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2')

$enabled = @()
foreach ($n in $names) {
  $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction SilentlyContinue
  if ($f -and "$($f.State)" -eq 'Enabled') { $enabled += $n }
}
if ($enabled.Count -eq 0) { throw 'The PowerShell 2.0 feature is not switched on in Windows features; the old engine registration may be a leftover.' }
Before 'enabled' ($enabled -join ',')
foreach ($n in $enabled) {
  $r = Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart
  if ($r.RestartNeeded) { Note 'Restart the computer to finish removing it.' }
}
After 'engineRegistered' (Test-Path 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine')
