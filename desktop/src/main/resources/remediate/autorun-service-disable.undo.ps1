$name = $Target.Subject
if ($name -notmatch '^[A-Za-z0-9_.\- ]{1,80}$') { throw 'Unexpected service name.' }
$svc = Get-Service | Where-Object { $_.Name -eq $name }
if (-not $svc) { throw ('No service named ' + $name + ' any more.') }
$st = Need 'startType'
if (@('Automatic', 'Manual', 'Disabled') -notcontains $st) { $st = 'Manual' }
Set-Service -InputObject $svc -StartupType $st
if ((Need 'status') -eq 'Running') { Start-Service -InputObject $svc }
After 'startType' (Get-Service | Where-Object { $_.Name -eq $name }).StartType
