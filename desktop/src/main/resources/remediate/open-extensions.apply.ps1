$browser, $id = $Target.Subject -split ':', 2
if ($id -notmatch '^[a-p]{32}$') { throw 'Unexpected extension id.' }
$map = @{ 'Chrome' = @('chrome', 'chrome'); 'Edge' = @('msedge', 'edge'); 'Brave' = @('brave', 'brave') }
if (-not $map.ContainsKey($browser)) { throw ('Blanktick does not know how to open ' + $browser + '.') }
$exe, $scheme = $map[$browser]
Start-Process -FilePath $exe -ArgumentList ($scheme + '://extensions/?id=' + $id)
