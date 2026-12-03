$b = Need 'OLLAMA_HOST'
if ($b -eq $Absent) { [Environment]::SetEnvironmentVariable('OLLAMA_HOST', $null, 'User') }
else { [Environment]::SetEnvironmentVariable('OLLAMA_HOST', $b, 'User') }
Note 'Restart Ollama for this to apply.'
