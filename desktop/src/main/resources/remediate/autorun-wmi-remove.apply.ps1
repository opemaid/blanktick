$name = $Target.Subject
if (-not $name -or $name -eq 'SCM Event Log Filter') { throw 'Not a subscription Blanktick removes.' }
$ns = 'root/subscription'
$filter = @(Get-CimInstance -Namespace $ns -ClassName __EventFilter | Where-Object { $_.Name -eq $name })
if ($filter.Count -ne 1) { throw ('No WMI event filter called ' + $name + ' any more.') }
$bindings = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding | Where-Object { "$($_.Filter)" -match [regex]::Escape($name) })
$consumers = @()
foreach ($b in $bindings) {
  foreach ($c in Get-CimInstance -Namespace $ns -ClassName __EventConsumer) {
    if ("$($b.Consumer)" -match [regex]::Escape($c.Name)) { $consumers += $c }
  }
}
$dir = Join-Path $env:ProgramData 'Blanktick\backups'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$file = Join-Path $dir ('wmi-subscription-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
@{
  filter = ($filter[0] | Select-Object Name, Query, QueryLanguage, EventNamespace)
  consumers = @($consumers | Select-Object @{n='Class';e={$_.CimClass.CimClassName}}, Name, CommandLineTemplate, ExecutablePath, ScriptText, ScriptingEngine, ScriptFileName)
  bindings = @($bindings | ForEach-Object { "$($_.Filter) -> $($_.Consumer)" })
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $file -Encoding UTF8
Before 'backup' $file
Before 'consumers' $consumers.Count
foreach ($b in $bindings) { Remove-CimInstance -InputObject $b }
foreach ($c in $consumers) { Remove-CimInstance -InputObject $c }
Remove-CimInstance -InputObject $filter[0]
After 'present' (@(Get-CimInstance -Namespace $ns -ClassName __EventFilter | Where-Object { $_.Name -eq $name }).Count -gt 0)
Note ('Removed. Its full definition was saved to ' + $file + ' in case it was yours.')
