$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Before 'RunAsPPL' (RegGet $k 'RunAsPPL')
RegSet $k 'RunAsPPL' 1 'DWord'
After 'RunAsPPL' (RegGet $k 'RunAsPPL')
Note 'Restart the computer for LSA protection to start.'
