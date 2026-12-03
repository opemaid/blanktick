$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$marker = '# blanktick-disabled '
$want = @{}
foreach ($p in ($Target.Evidence['entries'] -split ',')) {
  if ($p -match '^([^=\s]+)=([0-9A-Fa-f:.]+)$') { $want[$Matches[1].ToLowerInvariant() + '|' + $Matches[2]] = $true }
}
if ($want.Count -eq 0) { throw 'The finding names no hosts entries.' }
function IsWanted([string]$line) {
  $t = $line.Trim()
  if (-not $t -or $t.StartsWith('#')) { return $false }
  $parts = @($t -split '\s+')
  if ($parts.Count -lt 2) { return $false }
  for ($i = 1; $i -lt $parts.Count; $i++) {
    if ($parts[$i].StartsWith('#')) { break }
    if ($want.ContainsKey($parts[$i].ToLowerInvariant() + '|' + $parts[0])) { return $true }
  }
  return $false
}

$backupDir = Join-Path $env:ProgramData 'Blanktick\backups'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$backup = Join-Path $backupDir ('hosts-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.bak')
Copy-Item -LiteralPath $hosts -Destination $backup -Force
Before 'backup' $backup
$count = 0
$out = foreach ($l in [IO.File]::ReadAllLines($hosts)) {
  if (IsWanted $l) { $count++; $marker + $l } else { $l }
}
if ($count -eq 0) { throw 'None of the listed entries are in the hosts file any more.' }
Before 'disabledLines' $count
[IO.File]::WriteAllLines($hosts, [string[]]$out)
Clear-DnsClientCache
After 'disabledLines' $count
Note ('A copy of the previous hosts file is at ' + $backup + '.')
