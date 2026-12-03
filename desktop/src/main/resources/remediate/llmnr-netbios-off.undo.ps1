$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
RegRestore $k 'EnableMulticast' (Need 'EnableMulticast')
foreach ($pair in ((Need 'netbios') -split ',' | Where-Object { $_ })) {
  $idx, $opt = $pair -split ':'
  $a = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter ('Index = {0}' -f [int]$idx)
  if ($a) { Invoke-CimMethod -InputObject $a -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32][int]$opt } | Out-Null }
}
After 'EnableMulticast' (RegGet $k 'EnableMulticast')
