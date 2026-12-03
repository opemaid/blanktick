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

$count = 0
$out = foreach ($l in [IO.File]::ReadAllLines($hosts)) {
  if ($l.StartsWith($marker) -and (IsWanted $l.Substring($marker.Length))) { $count++; $l.Substring($marker.Length) } else { $l }
}
[IO.File]::WriteAllLines($hosts, [string[]]$out)
Clear-DnsClientCache
After 'restoredLines' $count
if ($count -eq 0) {
  Note 'There was nothing to switch back on: none of these lines are still marked as disabled. Something else (Docker Desktop rewrites its own entries, for example) has already restored or removed them.'
}
