$prefix = 'Microsoft.PowerShell.Core\Registry::HKEY_CURRENT_USER\Software\Microsoft\Office\'
$names = @('blockcontentexecutionfrominternet', 'vbawarnings')

foreach ($w in ((Need 'values') -split "`t" | Where-Object { $_ })) {
  $parts = $w -split '\|'
  if ($parts.Count -ne 3 -or -not $parts[0].StartsWith($prefix) -or $names -notcontains $parts[1]) { continue }
  RegSet $parts[0] $parts[1] ([int]$parts[2])
}
