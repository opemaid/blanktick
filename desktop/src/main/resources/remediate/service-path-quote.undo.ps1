$name = $Target.Subject
if ($name -notmatch '^[A-Za-z0-9_.\- ]{1,80}$') { throw 'Unexpected service name.' }
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $name
$kind = Need 'kind'
if (@('String', 'ExpandString') -notcontains $kind) { throw 'Unexpected value type in the log.' }
RegSet $k 'ImagePath' (Need 'ImagePath') $kind
