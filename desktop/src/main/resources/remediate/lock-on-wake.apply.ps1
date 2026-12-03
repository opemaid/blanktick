function LockIdx {
  $out = powercfg /qh SCHEME_CURRENT SUB_NONE CONSOLELOCK 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'powercfg could not read the sign-in-on-wake setting.' }
  $hex = @($out | ForEach-Object { if ($_ -match ':\s*0x([0-9a-fA-F]+)\s*$') { $Matches[1] } })
  if ($hex.Count -lt 2) { throw 'powercfg did not report the sign-in-on-wake setting.' }
  return @([Convert]::ToInt64($hex[$hex.Count - 2], 16), [Convert]::ToInt64($hex[$hex.Count - 1], 16))
}
function SetLock([int]$ac, [int]$dc) {
  powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK $ac
  if ($LASTEXITCODE -ne 0) { throw 'powercfg refused the change.' }
  powercfg /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK $dc
  powercfg /SETACTIVE SCHEME_CURRENT
}

$b = LockIdx
Before 'ac' $b[0]
Before 'dc' $b[1]
SetLock 1 1
$a = LockIdx
After 'ac' $a[0]
After 'dc' $a[1]
