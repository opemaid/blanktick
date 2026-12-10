$ids = @('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', '56a863a9-875e-4185-98a7-b882c64b5ce5', 'e6db77e5-3df2-4cf1-b95a-636979351e5b')
$key = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
function AsrAction([string]$id) {
  if (-not (Test-Path -LiteralPath $key)) { return $null }
  $item = Get-Item -LiteralPath $key
  foreach ($n in $item.GetValueNames()) { if ($n -ieq $id) { return "$($item.GetValue($n))" } }
  return $null
}

foreach ($id in $ids) { Before $id (AsrAction $id) }
Add-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions @('Enabled', 'Enabled', 'Enabled')
$on = @($ids | Where-Object { (AsrAction $_) -eq '1' }).Count
After 'blocking' $on
if ($on -lt $ids.Count) { Note 'Some rules did not switch on; a group policy may set them instead.' }
Note 'If something you use is blocked, Windows Security shows a notification; Undo in Blanktick switches the rules back.'
