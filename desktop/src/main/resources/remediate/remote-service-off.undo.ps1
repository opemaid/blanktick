$map = @{ 'Windows Remote Management' = 'WinRM'; 'Remote Registry' = 'RemoteRegistry' }
if (-not $map.ContainsKey($Target.Subject)) { throw ('Not a service this fix handles: ' + $Target.Subject) }
$name = $map[$Target.Subject]
$st = Need 'startType'
if (@('Automatic', 'Manual', 'Disabled') -notcontains $st) { $st = 'Manual' }
Set-Service -Name $name -StartupType $st
if ((Need 'status') -eq 'Running') { Start-Service -Name $name }
After 'status' (Get-Service -Name $name).Status
