$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
RegRestore $k 'NoAutoUpdate' (Need 'NoAutoUpdate')
$st = Need 'serviceStartType'
if (@('Automatic', 'Manual', 'Disabled') -contains $st) { Set-Service -Name wuauserv -StartupType $st }
