$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$svc = Get-Service -Name wuauserv
Before 'NoAutoUpdate' (RegGet $k 'NoAutoUpdate')
Before 'serviceStartType' $svc.StartType
if ((RegGet $k 'NoAutoUpdate') -eq 1) { RegSet $k 'NoAutoUpdate' 0 }
if ("$($svc.StartType)" -eq 'Disabled') { Set-Service -Name wuauserv -StartupType Manual }
After 'NoAutoUpdate' (RegGet $k 'NoAutoUpdate')
After 'serviceStartType' (Get-Service -Name wuauserv).StartType
