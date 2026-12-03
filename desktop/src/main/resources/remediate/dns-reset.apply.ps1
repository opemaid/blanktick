$changed = @()
foreach ($a in Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) {
  $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $a.InterfaceGuid
  $ns = RegGet $k 'NameServer'
  if ($ns) { $changed += ('{0}={1}' -f $a.ifIndex, (($ns -split '[,\s]+' | Where-Object { $_ }) -join ',')) }
}
if ($changed.Count -eq 0) {
  throw 'No connected adapter has a DNS server set by hand, so the server comes from your router. Change it in the router, or set a DNS server you trust.'
}
Before 'servers' ($changed -join '|')
foreach ($c in $changed) {
  $idx = [int]($c -split '=')[0]
  Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
}
Clear-DnsClientCache
