$policyPath = Join-Path $env:APPDATA 'Blanktick\ai-guard\policy.json'
$bots = @(("" + $Target.Evidence['bots']) -split ',\s*' | Where-Object { $_ -match '^[A-Za-z0-9._-]{1,64}$' })
if ($bots.Count -eq 0) { throw 'No bot names to switch.' }

$raw = $null
if (Test-Path -LiteralPath $policyPath -PathType Leaf) { $raw = Get-Content -LiteralPath $policyPath -Raw }
$policy = $null
if ($raw) { $policy = $raw | ConvertFrom-Json }
if (-not $policy) { $policy = [pscustomobject]@{} }
Before 'policy' $(if ($raw) { $policy | ConvertTo-Json -Depth 8 -Compress } else { $null })

if (-not $policy.PSObject.Properties['default']) { $policy | Add-Member -NotePropertyName default -NotePropertyValue ([pscustomobject]@{}) }
if ($policy.default.PSObject.Properties['mode'] -and $policy.default.mode -eq 'monitor') { $policy.default.mode = 'block' }
if (-not $policy.PSObject.Properties['bots']) { $policy | Add-Member -NotePropertyName bots -NotePropertyValue ([pscustomobject]@{}) }
foreach ($b in $bots) {
  if (-not $policy.bots.PSObject.Properties[$b]) { $policy.bots | Add-Member -NotePropertyName $b -NotePropertyValue ([pscustomobject]@{}) }
  if ($policy.bots.$b.PSObject.Properties['mode']) { $policy.bots.$b.mode = 'block' }
  else { $policy.bots.$b | Add-Member -NotePropertyName mode -NotePropertyValue 'block' }
}

New-Item -ItemType Directory -Force -Path (Split-Path $policyPath) | Out-Null
$json = $policy | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($policyPath, $json, (New-Object System.Text.UTF8Encoding($false)))
After 'policy' ((Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json) | ConvertTo-Json -Depth 8 -Compress)
Note ('The guard now blocks attacks on: ' + ($bots -join ', ') + '. Running bots pick this up within seconds; no restart needed.')
