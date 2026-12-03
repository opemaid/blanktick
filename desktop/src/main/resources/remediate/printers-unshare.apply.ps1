$shared = @(Get-Printer | Where-Object { $_.Shared })
if ($shared.Count -eq 0) { throw 'No printer is shared any more; nothing to change.' }
Before 'printers' (($shared | ForEach-Object { $_.Name + '|' + $_.ShareName }) -join "`t")
foreach ($p in $shared) { Set-Printer -Name $p.Name -Shared $false }
After 'sharedCount' (@(Get-Printer | Where-Object { $_.Shared }).Count)
