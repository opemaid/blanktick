$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
Before 'UseLogonCredential' (RegGet $k 'UseLogonCredential')
RegSet $k 'UseLogonCredential' 0 'DWord'
After 'UseLogonCredential' (RegGet $k 'UseLogonCredential')
Note 'Takes effect the next time you sign in. Sign out and back in to clear what is in memory now.'
