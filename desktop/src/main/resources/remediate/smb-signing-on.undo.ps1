Set-SmbClientConfiguration -RequireSecuritySignature ([bool]::Parse((Need 'clientRequire'))) -Force -Confirm:$false
Set-SmbServerConfiguration -RequireSecuritySignature ([bool]::Parse((Need 'serverRequire'))) -Force -Confirm:$false
