$name = $Target.Subject
if ($name -notmatch '^[A-Za-z0-9_.\- ]{1,80}$') { throw 'Unexpected service name.' }
$cim = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -eq $name })
if ($cim.Count -ne 1) { throw ('No service named ' + $name + '.') }
if ("$($cim[0].PathName)" -match 'system32|SysWOW64') { throw 'Windows own services are not switched off by Blanktick.' }
$svc = Get-Service | Where-Object { $_.Name -eq $name }
Before 'startType' $svc.StartType
Before 'status' $svc.Status
if ("$($svc.Status)" -eq 'Running') { Stop-Service -InputObject $svc -Force }
Set-Service -InputObject $svc -StartupType Disabled
$svc = Get-Service | Where-Object { $_.Name -eq $name }
After 'startType' $svc.StartType
After 'status' $svc.Status
Note 'The service is stopped and switched off, not uninstalled. Undo restores how it started.'
