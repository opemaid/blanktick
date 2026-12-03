$map = @{ 'Windows Remote Management' = 'WinRM'; 'Remote Registry' = 'RemoteRegistry' }
if (-not $map.ContainsKey($Target.Subject)) { throw ('Not a service this fix handles: ' + $Target.Subject) }
$name = $map[$Target.Subject]
$svc = Get-Service -Name $name
Before 'startType' $svc.StartType
Before 'status' $svc.Status
Stop-Service -Name $name -Force
Set-Service -Name $name -StartupType Disabled
$svc = Get-Service -Name $name
After 'status' $svc.Status
After 'startType' $svc.StartType
