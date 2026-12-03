$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
RegRestore $k 'UseLogonCredential' (Need 'UseLogonCredential') 'DWord'
After 'UseLogonCredential' (RegGet $k 'UseLogonCredential')
