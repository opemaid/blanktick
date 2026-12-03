$u = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$m = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
Before 'AutoConfigURL' (RegGet $u 'AutoConfigURL')
if ($null -ne (RegGet $u 'AutoConfigURL')) { Remove-ItemProperty -LiteralPath $u -Name 'AutoConfigURL' }
After 'AutoConfigURL' (RegGet $u 'AutoConfigURL')
$machine = RegGet $m 'AutoConfigURL'
if ($machine) { Note ('A machine-wide proxy script is also set (' + $machine + '). That one needs an administrator or your IT department to remove.') }
