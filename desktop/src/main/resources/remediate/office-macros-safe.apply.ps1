$prefix = 'Microsoft.PowerShell.Core\Registry::HKEY_CURRENT_USER\Software\Microsoft\Office\'
$names = @('blockcontentexecutionfrominternet', 'vbawarnings')

$weak = @()
$root = 'HKCU:\Software\Microsoft\Office'
if (Test-Path $root) {
  foreach ($ver in Get-ChildItem $root -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+\.\d+$' }) {
    foreach ($app in @('Word', 'Excel', 'PowerPoint', 'Outlook', 'Access', 'Publisher', 'Visio')) {
      $sec = Join-Path (Join-Path $ver.PSPath $app) 'Security'
      if (-not (Test-Path -LiteralPath $sec)) { continue }
      if ((RegGet $sec 'blockcontentexecutionfrominternet') -eq 0) { $weak += ($sec + '|blockcontentexecutionfrominternet|0') }
      if ((RegGet $sec 'vbawarnings') -eq 1) { $weak += ($sec + '|vbawarnings|1') }
    }
  }
}
Before 'values' ($weak -join "`t")
foreach ($w in $weak) {
  $parts = $w -split '\|'
  Remove-ItemProperty -LiteralPath $parts[0] -Name $parts[1]
}
After 'restored' $weak.Count
foreach ($pol in @('HKCU:\Software\Policies\Microsoft\Office', 'HKLM:\Software\Policies\Microsoft\Office')) {
  if (Test-Path $pol) {
    $hits = @(Get-ChildItem $pol -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -eq 'Security' } |
      Where-Object { (RegGet $_.PSPath 'blockcontentexecutionfrominternet') -eq 0 -or (RegGet $_.PSPath 'vbawarnings') -eq 1 })
    if ($hits.Count -gt 0) { Note ('Weaker macro settings are also set by policy under ' + $pol + '; that is your organisation''s setting and was left alone.') }
  }
}
if ($weak.Count -eq 0) { Note 'Nothing to change in your own Office settings; the weakening comes from a policy.' }
