# ---- Blanktick fix prelude --------------------------------------------------
# Shared by every fix. $Target and $Before are set above this line by Blanktick,
# as single-quoted literals. Output protocol: one key=value per line.
#   before.<k>=<v>  the value this fix replaced (kept in fixes.jsonl for undo)
#   after.<k>=<v>   the value read back after the change
#   note=<text>     something the person should know
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Absent = '<absent>'

function BtStr($v) {
  if ($null -eq $v) { return $Absent }
  return ("$v" -replace '[\r\n]+', ' ')
}
function Before([string]$k, $v) { Write-Output ('before.' + $k + '=' + (BtStr $v)) }
function After([string]$k, $v) { Write-Output ('after.' + $k + '=' + (BtStr $v)) }
function Note([string]$t) { Write-Output ('note=' + ($t -replace '[\r\n]+', ' ')) }

function RegGet([string]$path, [string]$name) {
  try { return (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}
function RegSet([string]$path, [string]$name, $value, [string]$type = 'DWord') {
  if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
  New-ItemProperty -LiteralPath $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
}
# Puts a registry value back to what Before captured: deleted if it was absent.
function RegRestore([string]$path, [string]$name, [string]$before, [string]$type = 'DWord') {
  if ($before -eq $Absent) {
    if (Test-Path -LiteralPath $path) { Remove-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue }
  } else {
    RegSet $path $name $before $type
  }
}
function Need([string]$key) {
  if (-not $Before.ContainsKey($key)) { throw "The log entry is missing '$key'; undo would be a guess, so it was not attempted." }
  return $Before[$key]
}
