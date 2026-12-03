foreach ($c in ((Need 'servers') -split '\|' | Where-Object { $_ })) {
  $idx, $list = $c -split '=', 2
  $servers = @($list -split ',' | Where-Object { $_ } | ForEach-Object { ([ipaddress]$_).ToString() })
  if ($servers.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex ([int]$idx) -ServerAddresses $servers }
}
Clear-DnsClientCache
