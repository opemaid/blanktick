$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$v = RegGet $k 'NoDriveTypeAutoRun'
Before 'NoDriveTypeAutoRun' $v
$new = if ($null -eq $v) { 0x95 } else { ([int]$v) -bor 0x04 }
RegSet $k 'NoDriveTypeAutoRun' $new
After 'NoDriveTypeAutoRun' (RegGet $k 'NoDriveTypeAutoRun')
