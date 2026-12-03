$map = @{ 'behaviour monitoring' = 'DisableBehaviorMonitoring'; 'download and attachment scanning' = 'DisableIOAVProtection'; 'network inspection' = 'DisableIntrusionPreventionSystem' }
if (-not $map.ContainsKey($Target.Subject)) { throw ('Not a protection this fix handles: ' + $Target.Subject) }
$param = $map[$Target.Subject]

$splat = @{ $param = [bool]::Parse((Need 'value')) }
Set-MpPreference @splat
