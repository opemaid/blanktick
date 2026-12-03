Before 'clientRequire' ((Get-SmbClientConfiguration).RequireSecuritySignature)
Before 'serverRequire' ((Get-SmbServerConfiguration).RequireSecuritySignature)
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force -Confirm:$false
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force -Confirm:$false
After 'clientRequire' ((Get-SmbClientConfiguration).RequireSecuritySignature)
After 'serverRequire' ((Get-SmbServerConfiguration).RequireSecuritySignature)
