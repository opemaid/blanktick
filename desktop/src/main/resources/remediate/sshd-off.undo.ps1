$name = 'sshd'

$st = Need 'startType'
if (@('Automatic', 'Manual', 'Disabled') -notcontains $st) { $st = 'Manual' }
Set-Service -Name $name -StartupType $st
if ((Need 'status') -eq 'Running') { Start-Service -Name $name }
After 'status' (Get-Service -Name $name).Status
