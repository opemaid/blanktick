Before 'DisableRealtimeMonitoring' ((Get-MpPreference).DisableRealtimeMonitoring)
Set-MpPreference -DisableRealtimeMonitoring $false
Start-Sleep -Seconds 2
$on = (Get-MpComputerStatus).RealTimeProtectionEnabled
After 'RealTimeProtectionEnabled' $on
if (-not $on) { Note 'Windows did not turn it on. Tamper Protection, a group policy or another antivirus is in control: open Windows Security > Virus & threat protection.' }
