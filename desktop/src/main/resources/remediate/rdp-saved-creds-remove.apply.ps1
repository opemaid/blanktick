$targets = @(cmdkey /list | ForEach-Object { if ($_ -match 'target=(TERMSRV/\S+)') { $Matches[1] } } | Sort-Object -Unique)
if ($targets.Count -eq 0) { throw 'No saved Remote Desktop passwords were found for your account.' }
Before 'count' $targets.Count
foreach ($t in $targets) {
  & cmdkey ('/delete:' + $t) | Out-Null
  if ($LASTEXITCODE -ne 0) { Note ('Could not delete ' + $t + '.') }
}
After 'count' @(cmdkey /list | Where-Object { $_ -match 'target=TERMSRV/' }).Count
