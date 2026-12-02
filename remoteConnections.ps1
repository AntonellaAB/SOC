# Conexiones activas hacia Internet, con el programa que las abrió
Get-NetTCPConnection -State Established |
  Where-Object { $_.RemoteAddress -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1|0\.0)' } |
  Select-Object RemoteAddress, RemotePort, @{n='Proceso';e={(Get-Process -Id $_.OwningProcess).Path}} |
  Sort-Object Proceso | Format-Table -AutoSize

# Sesiones de escritorio remoto
quser; qwinsta

# Conexiones entrantes de AnyDesk (quién se conectó y desde qué IP)
Get-Content "$env:ProgramData\AnyDesk\connection_trace.txt"
Get-ChildItem 'C:\Users\*\AppData\Roaming\AnyDesk\connection_trace.txt' | ForEach-Object { $_.FullName; Get-Content $_ }
Select-String -Path "$env:ProgramData\AnyDesk\ad_svc.trace" -Pattern 'Logged in from|Incoming' | Select-Object -Last 30

# Otras herramientas de control remoto instaladas
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  Where-Object DisplayName -match 'AnyDesk|TeamViewer|RustDesk|ScreenConnect|Splashtop|UltraVNC|TightVNC|Atera|Supremo|Ammyy' |
  Select-Object DisplayName, InstallDate
