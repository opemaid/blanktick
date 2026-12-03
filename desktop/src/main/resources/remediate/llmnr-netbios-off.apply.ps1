$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
Before 'EnableMulticast' (RegGet $k 'EnableMulticast')
$adapters = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' |
  Where-Object { $_.TcpipNetbiosOptions -eq 0 -or $_.TcpipNetbiosOptions -eq 1 })
Before 'netbios' (($adapters | ForEach-Object { '{0}:{1}' -f $_.Index, $_.TcpipNetbiosOptions }) -join ',')
RegSet $k 'EnableMulticast' 0
foreach ($a in $adapters) {
  $r = Invoke-CimMethod -InputObject $a -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 }
  if ($r.ReturnValue -ne 0) { Note ('Adapter "{0}" did not accept the NetBIOS change (code {1}).' -f $a.Description, $r.ReturnValue) }
}
After 'EnableMulticast' (RegGet $k 'EnableMulticast')
