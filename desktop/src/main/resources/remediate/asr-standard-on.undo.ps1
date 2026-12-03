$ids = @('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', '56a863a9-875e-4185-98a7-b882c64b5ce5', 'e6db77e5-3df2-4cf1-b95a-636979351e5b')
$key = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
function AsrAction([string]$id) {
  if (-not (Test-Path -LiteralPath $key)) { return $null }
  $item = Get-Item -LiteralPath $key
  foreach ($n in $item.GetValueNames()) { if ($n -ieq $id) { return "$($item.GetValue($n))" } }
  return $null
}

foreach ($id in $ids) {
  $b = Need $id
  if ($b -eq $Absent) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $id }
  elseif (@('0', '1', '2', '6') -contains $b) { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions ([int]$b) }
}
After 'blocking' (@($ids | Where-Object { (AsrAction $_) -eq '1' }).Count)
