$map = @{ 'behaviour monitoring' = 'DisableBehaviorMonitoring'; 'download and attachment scanning' = 'DisableIOAVProtection'; 'network inspection' = 'DisableIntrusionPreventionSystem' }
if (-not $map.ContainsKey($Target.Subject)) { throw ('Not a protection this fix handles: ' + $Target.Subject) }
$param = $map[$Target.Subject]

Before 'value' ((Get-MpPreference).$param)
$splat = @{ $param = $false }
Set-MpPreference @splat
After 'value' ((Get-MpPreference).$param)
