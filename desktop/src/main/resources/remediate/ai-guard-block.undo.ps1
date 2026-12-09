$policyPath = Join-Path $env:APPDATA 'Blanktick\ai-guard\policy.json'
$b = Need 'policy'
if ($b -eq $Absent) {
  if (Test-Path -LiteralPath $policyPath) { Remove-Item -LiteralPath $policyPath -Force }
} else {
  $json = ($b | ConvertFrom-Json) | ConvertTo-Json -Depth 8
  [System.IO.File]::WriteAllText($policyPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}
Note 'The guard policy is back to how it was. Running bots pick this up within seconds.'
