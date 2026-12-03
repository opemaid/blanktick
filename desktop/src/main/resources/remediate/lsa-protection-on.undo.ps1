$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
RegRestore $k 'RunAsPPL' (Need 'RunAsPPL') 'DWord'
After 'RunAsPPL' (RegGet $k 'RunAsPPL')
