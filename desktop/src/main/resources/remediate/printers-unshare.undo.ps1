foreach ($item in ((Need 'printers') -split "`t" | Where-Object { $_ })) {
  $i = $item.LastIndexOf('|')
  if ($i -lt 1) { continue }
  $name = $item.Substring(0, $i)
  $share = $item.Substring($i + 1)
  if ($share) { Set-Printer -Name $name -Shared $true -ShareName $share } else { Set-Printer -Name $name -Shared $true }
}
After 'sharedCount' (@(Get-Printer | Where-Object { $_.Shared }).Count)
