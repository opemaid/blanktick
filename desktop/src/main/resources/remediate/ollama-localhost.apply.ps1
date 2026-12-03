Before 'OLLAMA_HOST' ([Environment]::GetEnvironmentVariable('OLLAMA_HOST', 'User'))
[Environment]::SetEnvironmentVariable('OLLAMA_HOST', '127.0.0.1', 'User')
After 'OLLAMA_HOST' ([Environment]::GetEnvironmentVariable('OLLAMA_HOST', 'User'))
$m = [Environment]::GetEnvironmentVariable('OLLAMA_HOST', 'Machine')
if ($m) { Note ('A machine-wide OLLAMA_HOST=' + $m + ' is also set; your account''s value now takes precedence for programs you start.') }
Note 'Quit Ollama from the system tray and start it again for this to apply.'
