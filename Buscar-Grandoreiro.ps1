<#
.SYNOPSIS
    Barrido de indicios de Grandoreiro (incidente de la cuenta amareco@, nov/dic 2026).
    SOLO LECTURA: no borra, no deshabilita ni modifica nada en los equipos.

.DESCRIPTION
    Busca en cada equipo:
      - Carpetas y archivos con nombres aleatorios en C:\Users\Public
      - Ejecutables y scripts dentro de C:\Users\Public
      - Archivos en AppData\Roaming\Microsoft\Edge\Update (ruta falsa usada por el malware)
      - Scripts .vbs/.js/.hta en Temp (incluidas carpetas Rar$DIa*) y en Descargas
      - ZIP en Descargas cuyo SHA-256 coincide con los IOC conocidos
      - Tareas programadas sospechosas (p. ej. "OneDrive Startup Update <GUID>")
      - Entradas de inicio automatico (Run/RunOnce) y carpetas de Inicio
      - Servicios y procesos que corren desde Public, Temp o la ruta falsa de Edge
      - Microsoft Defender: proteccion desactivada, exclusiones y amenazas detectadas

    Resultado por equipo: PROBABLE INFECCION / REVISAR / SIN INDICIOS.

.EXAMPLE
    # 1) Solo este equipo (PowerShell como administrador)
    .\Buscar-Grandoreiro.ps1

.EXAMPLE
    # 2) Equipos puntuales por WinRM
    .\Buscar-Grandoreiro.ps1 -Equipos PC40,PC12,PC33

.EXAMPLE
    # 3) Todas las PC habilitadas del dominio (requiere modulo ActiveDirectory / RSAT)
    .\Buscar-Grandoreiro.ps1 -TodoElDominio

.EXAMPLE
    # 4) Sin WinRM: cada PC lo corre como script de inicio por GPO y deja su CSV en una carpeta compartida
    .\Buscar-Grandoreiro.ps1 -Salida \\FS01\TI$\Barrido
    # ...y despues, desde un equipo de TI, se junta todo:
    .\Buscar-Grandoreiro.ps1 -Consolidar -Salida \\FS01\TI$\Barrido
#>
[CmdletBinding()]
param(
    [string[]]$Equipos,
    [switch]$TodoElDominio,
    [switch]$IncluirServidores,
    [switch]$Consolidar,
    [string]$Salida = (Join-Path (Get-Location) ("Barrido_Grandoreiro_" + (Get-Date -Format 'yyyyMMdd_HHmm'))),
    [int]$Dias = 60,
    [int]$Simultaneos = 16,
    [string[]]$HashesIOC = @(
        '822F14F887605DFE0425994550174D3867AE29A335F186396485A203103B9A16', # 0ytksBol_xckagzvnCial.zip
        '03FC64D60CFD0D8B456CE4C9B3B62DD523402837BD4C4B7508589F793A23B319'  # 0_2J69HO-AS90YEMemo2543Aprob8OIJKRFNQ.zip
    )
)

# =====================================================================
# Bloque de escaneo: se ejecuta en cada equipo (local o remoto)
# =====================================================================
$Escaneo = {
    param([int]$Dias, [string[]]$HashesIOC)

    $ErrorActionPreference = 'SilentlyContinue'
    $pc     = $env:COMPUTERNAME
    $desde  = (Get-Date).AddDays(-$Dias)
    $iocs   = @($HashesIOC | ForEach-Object { $_.ToUpper() })
    $lista  = New-Object System.Collections.Generic.List[object]

    function Add-H {
        param($Categoria, $Severidad, $Ruta, $Detalle, $Fecha)
        $f = ''
        if ($Fecha -is [datetime]) { $f = $Fecha.ToString('yyyy-MM-dd HH:mm') } elseif ($Fecha) { $f = "$Fecha" }
        $lista.Add([pscustomobject]@{
            Equipo    = $pc
            Severidad = $Severidad
            Categoria = $Categoria
            Ruta      = "$Ruta"
            Detalle   = "$Detalle"
            Fecha     = $f
        })
    }

    # Patrones
    $rxEdgeFalso  = '\\AppData\\Roaming\\Microsoft\\Edge\\Update\\|%appdata%\\Microsoft\\Edge\\Update\\'
    $rxSospechoso = '\\Users\\Public\\|%public%|\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|%temp%|wscript|cscript|mshta|-enc\b|-encodedcommand'
    $rxRoaming    = '\\AppData\\Roaming\\|%appdata%'
    $rxPermitido  = 'OneDriveStandaloneUpdater\.exe|\\OneDrive\\OneDrive\.exe|BraveUpdate\.exe|GoogleUpdate\.exe|MicrosoftEdgeUpdate\.exe|\\Zoom\\bin\\|Teams\.exe'
    $rxAleatorio  = '^[a-z]{8,30}$'
    $extPeligro   = '.exe','.dll','.scr','.vbs','.vbe','.js','.jse','.hta','.ps1','.bat','.cmd'

    function Get-Sev([string]$texto) {
        if (-not $texto)                     { return $null }
        if ($texto -match $rxEdgeFalso)      { return 'Alta' }
        if ($texto -match $rxPermitido)      { return $null }
        if ($texto -match $rxSospechoso)     { return 'Alta' }
        if ($texto -match $rxRoaming)        { return 'Media' }
        return $null
    }

    function Test-IOC($archivo) {
        if ($archivo.Length -gt 50MB) { return $false }
        $hash = (Get-FileHash -LiteralPath $archivo.FullName -Algorithm SHA256).Hash
        return ($hash -and ($iocs -contains $hash))
    }

    # ---------------------------------------------------------------
    # 1. C:\Users\Public
    # ---------------------------------------------------------------
    $pub = $env:PUBLIC
    if (-not $pub) { $pub = Join-Path $env:SystemDrive 'Users\Public' }
    $carpetasNormales = 'Desktop','Documents','Downloads','Music','Pictures','Videos','Libraries','AccountPictures'

    foreach ($item in (Get-ChildItem -LiteralPath $pub -Force)) {
        if ($item.PSIsContainer) {
            if ($carpetasNormales -notcontains $item.Name) {
                $arch = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -Force -File)
                $sev  = 'Media'
                if ($item.Name -cmatch $rxAleatorio) { $sev = 'Alta' }
                $nombres = ($arch | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($([math]::Round($_.Length/1KB)) KB)" }) -join ', '
                Add-H 'Carpeta rara en Public' $sev $item.FullName "$($arch.Count) archivo(s): $nombres" $item.LastWriteTime
                foreach ($a in $arch) {
                    if (Test-IOC $a) { Add-H 'Hash conocido (IOC)' 'Alta' $a.FullName 'SHA-256 coincide con un IOC del incidente' $a.LastWriteTime }
                }
            }
        }
        elseif ($item.Name -ne 'desktop.ini') {
            $base = [IO.Path]::GetFileNameWithoutExtension($item.Name)
            $sev  = 'Media'
            if (($extPeligro -contains $item.Extension.ToLower()) -or
                ('.zip','.xml','.cfg','.tmp','.dat','.auv','.rpn' -contains $item.Extension.ToLower()) -or
                ($base -cmatch $rxAleatorio) -or ($base -match '^[0-9A-F]{8}$')) { $sev = 'Alta' }
            Add-H 'Archivo en raiz de Public' $sev $item.FullName "$([math]::Round($item.Length/1KB)) KB" $item.LastWriteTime
            if (Test-IOC $item) { Add-H 'Hash conocido (IOC)' 'Alta' $item.FullName 'SHA-256 coincide con un IOC del incidente' $item.LastWriteTime }
        }
    }

    # Ejecutables o scripts en cualquier subcarpeta de Public (excepto los ya reportados en la raiz)
    Get-ChildItem -LiteralPath $pub -Recurse -Force -File |
        Where-Object { ($extPeligro -contains $_.Extension.ToLower()) -and ($_.DirectoryName -ne $pub) } |
        ForEach-Object { Add-H 'Ejecutable/script en Public' 'Alta' $_.FullName "$([math]::Round($_.Length/1KB)) KB" $_.LastWriteTime }

    # ---------------------------------------------------------------
    # 2. Perfiles de usuario
    # ---------------------------------------------------------------
    $perfiles = Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force |
        Where-Object { 'Public','Default','Default User','All Users' -notcontains $_.Name }

    foreach ($p in $perfiles) {
        # 2a. Ruta falsa de Edge (Edge real se actualiza desde Program Files (x86)\Microsoft\EdgeUpdate)
        $edge = Join-Path $p.FullName 'AppData\Roaming\Microsoft\Edge\Update'
        Get-ChildItem -LiteralPath $edge -Force -File | ForEach-Object {
            $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
            Add-H 'Archivo en Edge\Update falso' 'Alta' $_.FullName "$([math]::Round($_.Length/1KB)) KB; SHA256=$h" $_.CreationTime
        }

        # 2b. Scripts extraidos por WinRAR en Temp (Rar$DIa*)
        $temp = Join-Path $p.FullName 'AppData\Local\Temp'
        Get-ChildItem -LiteralPath $temp -Directory -Force -Filter 'Rar$DIa*' | ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -Recurse -Force -File |
                Where-Object { '.vbs','.vbe','.js','.jse','.hta','.exe' -contains $_.Extension.ToLower() } |
                ForEach-Object { Add-H 'Script en Temp (Rar$DIa)' 'Alta' $_.FullName "$([math]::Round($_.Length/1KB)) KB" $_.LastWriteTime }
        }

        # 2c. Scripts sueltos en Temp
        Get-ChildItem -LiteralPath $temp -Force -File |
            Where-Object { ('.vbs','.vbe','.js','.jse','.hta' -contains $_.Extension.ToLower()) -and $_.LastWriteTime -ge $desde } |
            ForEach-Object { Add-H 'Script en Temp' 'Media' $_.FullName "$([math]::Round($_.Length/1KB)) KB" $_.LastWriteTime }

        # 2d. Descargas: scripts y ZIP con hash conocido
        $desc = Join-Path $p.FullName 'Downloads'
        Get-ChildItem -LiteralPath $desc -Recurse -Force -File |
            Where-Object { $_.LastWriteTime -ge $desde } | ForEach-Object {
                $ext = $_.Extension.ToLower()
                if ('.vbs','.vbe','.js','.jse','.hta' -contains $ext) {
                    Add-H 'Script en Descargas' 'Media' $_.FullName "$([math]::Round($_.Length/1KB)) KB" $_.LastWriteTime
                }
                elseif ($ext -eq '.zip' -and (Test-IOC $_)) {
                    Add-H 'Hash conocido (IOC)' 'Alta' $_.FullName 'ZIP del phishing (SHA-256 coincide)' $_.LastWriteTime
                }
            }

        # 2e. Carpeta de Inicio del usuario
        $inicio = Join-Path $p.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        Get-ChildItem -LiteralPath $inicio -Force -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
            $sev = 'Media'; if ($extPeligro -contains $_.Extension.ToLower()) { $sev = 'Alta' }
            Add-H 'Carpeta de Inicio' $sev $_.FullName '' $_.LastWriteTime
        }
    }

    # Carpeta de Inicio comun
    $inicioComun = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
    Get-ChildItem -LiteralPath $inicioComun -Force -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
        $sev = 'Media'; if ($extPeligro -contains $_.Extension.ToLower()) { $sev = 'Alta' }
        Add-H 'Carpeta de Inicio' $sev $_.FullName '' $_.LastWriteTime
    }

    # ---------------------------------------------------------------
    # 3. Tareas programadas
    # ---------------------------------------------------------------
    foreach ($t in (Get-ScheduledTask)) {
        foreach ($a in $t.Actions) {
            if (-not $a.Execute) { continue }
            $txt = ("$($a.Execute) $($a.Arguments)").Trim()
            $sev = Get-Sev $txt
            if ($t.TaskName -like 'OneDrive Startup Update*') { $sev = 'Alta' }
            if ($sev) {
                $info = $t | Get-ScheduledTaskInfo
                Add-H 'Tarea programada' $sev "$($t.TaskPath)$($t.TaskName)" "Estado=$($t.State); Ultima ejecucion=$($info.LastRunTime); Accion=$txt" $t.Date
            }
        }
    }

    # ---------------------------------------------------------------
    # 4. Inicio automatico en el registro (HKLM y usuarios con sesion cargada)
    # ---------------------------------------------------------------
    $claves = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
        $claves += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $claves += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $claves) {
        $props = Get-ItemProperty -Path $k
        if (-not $props) { continue }
        foreach ($pr in $props.PSObject.Properties) {
            if ($pr.Name -like 'PS*') { continue }
            $sev = Get-Sev "$($pr.Value)"
            if ($sev) { Add-H 'Inicio automatico (Run)' $sev "$k\$($pr.Name)" "$($pr.Value)" '' }
        }
    }

    # ---------------------------------------------------------------
    # 5. Servicios
    # ---------------------------------------------------------------
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '\\Users\\Public\\|\\AppData\\|\\Temp\\' } | ForEach-Object {
        Add-H 'Servicio' 'Alta' $_.Name "Estado=$($_.State); Inicio=$($_.StartMode); Ruta=$($_.PathName)" ''
    }

    # ---------------------------------------------------------------
    # 6. Procesos en ejecucion
    # ---------------------------------------------------------------
    $conexiones = @(Get-NetTCPConnection -State Established)
    Get-CimInstance Win32_Process | ForEach-Object {
        $ruta = "$($_.ExecutablePath)"
        $sev  = $null
        if ($ruta -match '\\Users\\Public\\' -or $ruta -match $rxEdgeFalso) { $sev = 'Alta' }
        elseif ($ruta -match '\\AppData\\Local\\Temp\\')                    { $sev = 'Media' }
        elseif ($_.Name -match '^(wscript|cscript|mshta)\.exe$')            { $sev = 'Media' }
        if ($sev) {
            $procId = $_.ProcessId
            $rem = ($conexiones | Where-Object { $_.OwningProcess -eq $procId } |
                    ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" }) -join ', '
            Add-H 'Proceso' $sev $ruta "PID=$procId; Comando=$($_.CommandLine); Conexiones=$rem" $_.CreationDate
        }
    }

    # ---------------------------------------------------------------
    # 7. Microsoft Defender
    # ---------------------------------------------------------------
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop
        if ($st.RealTimeProtectionEnabled -eq $false) { Add-H 'Defender' 'Alta' 'Proteccion en tiempo real' 'DESACTIVADA' '' }
        if ($st.AntivirusEnabled -eq $false)          { Add-H 'Defender' 'Media' 'Antivirus' 'Defender no es el antivirus activo o esta deshabilitado' '' }

        $mp = Get-MpPreference
        foreach ($x in @($mp.ExclusionPath))      { if ($x) { Add-H 'Defender' 'Media' 'Exclusion de ruta' $x '' } }
        foreach ($x in @($mp.ExclusionProcess))   { if ($x) { Add-H 'Defender' 'Media' 'Exclusion de proceso' $x '' } }
        foreach ($x in @($mp.ExclusionExtension)) { if ($x) { Add-H 'Defender' 'Media' 'Exclusion de extension' $x '' } }

        $nombres = @{}
        Get-MpThreat | ForEach-Object { $nombres[[string]$_.ThreatID] = $_.ThreatName }
        Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $desde } | ForEach-Object {
            $n   = $nombres[[string]$_.ThreatID]
            $sev = 'Media'; if ($n -match 'Grandoreiro|Banker|VBS|Trojan|Backdoor') { $sev = 'Alta' }
            Add-H 'Defender' $sev "Amenaza detectada: $n" (($_.Resources) -join '; ') $_.InitialDetectionTime
        }
    }
    catch {
        Add-H 'Defender' 'Info' 'Defender' 'No se pudo consultar (otro antivirus o servicio detenido)' ''
    }

    Add-H 'Escaneo' 'Info' '' "Escaneo completado. Usuario=$env:USERNAME; Perfiles revisados=$(@($perfiles).Count)" (Get-Date)
    return $lista.ToArray()
}

# =====================================================================
# Ejecucion
# =====================================================================
$sep = ';'   # separador de CSV para Excel en espanol
if (-not (Test-Path $Salida)) { New-Item -ItemType Directory -Path $Salida -Force | Out-Null }

$modoLocal    = $false
$noAlcanzados = @()
$campos       = 'Equipo','Severidad','Categoria','Ruta','Detalle','Fecha'

if ($Consolidar) {
    Write-Host "Consolidando resultados de $Salida ..." -ForegroundColor Cyan
    $resultados = @(Get-ChildItem -Path $Salida -Filter '*_hallazgos.csv' | ForEach-Object { Import-Csv $_.FullName -Delimiter $sep })
    $lista = @($resultados | Select-Object -ExpandProperty Equipo -Unique)
}
elseif ($Equipos -or $TodoElDominio) {
    if ($TodoElDominio) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $ad = Get-ADComputer -Filter 'Enabled -eq $true' -Properties OperatingSystem
        if (-not $IncluirServidores) { $ad = $ad | Where-Object { $_.OperatingSystem -notlike '*Server*' } }
        $Equipos = @($ad | Select-Object -ExpandProperty Name)
    }
    $lista = $Equipos
    Write-Host "Escaneando $($lista.Count) equipo(s) por WinRM (hasta $Simultaneos a la vez)..." -ForegroundColor Cyan
    $errRem = $null
    $resultados = @(Invoke-Command -ComputerName $lista -ScriptBlock $Escaneo -ArgumentList $Dias, $HashesIOC `
                    -ThrottleLimit $Simultaneos -ErrorAction SilentlyContinue -ErrorVariable errRem |
                    Select-Object $campos)
    $alcanzados   = @($resultados | Select-Object -ExpandProperty Equipo -Unique)
    $noAlcanzados = @($lista | Where-Object { $alcanzados -notcontains $_ })
}
else {
    $modoLocal = $true
    $esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $esAdmin) { Write-Warning 'No se esta ejecutando como administrador: algunos datos (Defender, otros perfiles) pueden faltar.' }
    Write-Host "Escaneando este equipo ($env:COMPUTERNAME)..." -ForegroundColor Cyan
    $resultados = @(& $Escaneo $Dias $HashesIOC)
    $lista = @($env:COMPUTERNAME)
}

# ---- Archivos de detalle ----
if ($modoLocal) {
    $resultados | Select-Object $campos |
        Export-Csv (Join-Path $Salida "$($env:COMPUTERNAME)_hallazgos.csv") -NoTypeInformation -Encoding UTF8 -Delimiter $sep
}
elseif (-not $Consolidar) {
    $resultados | Export-Csv (Join-Path $Salida 'hallazgos_consolidado.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $sep
}
if ($noAlcanzados.Count) {
    $noAlcanzados | ForEach-Object { [pscustomobject]@{ Equipo = $_; Motivo = 'Sin respuesta por WinRM (apagado, fuera de red o WinRM deshabilitado)' } } |
        Export-Csv (Join-Path $Salida 'no_alcanzados.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $sep
}

# ---- Resumen por equipo ----
$resumen = foreach ($g in ($resultados | Group-Object Equipo)) {
    $h = @($g.Group | Where-Object { $_.Severidad -ne 'Info' })
    $alta  = @($h | Where-Object { $_.Severidad -eq 'Alta' }).Count
    $media = @($h | Where-Object { $_.Severidad -eq 'Media' }).Count
    $veredicto = 'SIN INDICIOS'
    if ($media) { $veredicto = 'REVISAR' }
    if ($alta)  { $veredicto = 'PROBABLE INFECCION' }
    [pscustomobject]@{
        Equipo     = $g.Name
        Veredicto  = $veredicto
        Alta       = $alta
        Media      = $media
        Archivos   = @($h | Where-Object { $_.Categoria -match 'Public|IOC|Edge|Temp|Descargas' }).Count
        Tareas     = @($h | Where-Object { $_.Categoria -eq 'Tarea programada' }).Count
        Inicio     = @($h | Where-Object { $_.Categoria -match 'Run|Carpeta de Inicio' }).Count
        Servicios  = @($h | Where-Object { $_.Categoria -eq 'Servicio' }).Count
        Procesos   = @($h | Where-Object { $_.Categoria -eq 'Proceso' }).Count
        Defender   = @($h | Where-Object { $_.Categoria -eq 'Defender' }).Count
    }
}
$resumen = @($resumen | Sort-Object @{e={ switch ($_.Veredicto) { 'PROBABLE INFECCION' {0} 'REVISAR' {1} default {2} } }}, @{e='Alta';Descending=$true}, Equipo)
$resumen | Export-Csv (Join-Path $Salida 'resumen_por_equipo.csv') -NoTypeInformation -Encoding UTF8 -Delimiter $sep

# ---- Reporte HTML ----
$detalle = @($resultados | Where-Object { $_.Severidad -ne 'Info' } |
           Sort-Object @{e={ if ($_.Severidad -eq 'Alta') {0} else {1} }}, Equipo, Categoria |
           Select-Object $campos)
$css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;color:#111;margin:24px}
h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:28px 0 8px;border-bottom:2px solid #111;padding-bottom:4px}
p.meta{color:#555;margin:0 0 16px}
table{border-collapse:collapse;width:100%;font-size:12px}
th{background:#111;color:#fff;text-align:left;padding:6px}
td{border-bottom:1px solid #ccc;padding:5px 6px;vertical-align:top;word-break:break-all}
tr:nth-child(even) td{background:#f4f4f4}
.kpi{display:inline-block;border:1px solid #111;padding:10px 16px;margin:0 8px 8px 0;min-width:120px}
.kpi b{display:block;font-size:24px}
</style>
'@
$nInf  = @($resumen | Where-Object { $_.Veredicto -eq 'PROBABLE INFECCION' }).Count
$nRev  = @($resumen | Where-Object { $_.Veredicto -eq 'REVISAR' }).Count
$nOk   = @($resumen | Where-Object { $_.Veredicto -eq 'SIN INDICIOS' }).Count
$kpis  = "<div class='kpi'><b>$($resumen.Count)</b>equipos escaneados</div>" +
         "<div class='kpi'><b>$nInf</b>probable infeccion</div>" +
         "<div class='kpi'><b>$nRev</b>revisar</div>" +
         "<div class='kpi'><b>$nOk</b>sin indicios</div>" +
         "<div class='kpi'><b>$($noAlcanzados.Count)</b>no alcanzados</div>"
$htmlResumen = $resumen | ConvertTo-Html -Fragment
$htmlDetalle = if ($detalle.Count) { $detalle | ConvertTo-Html -Fragment } else { '<p>Sin hallazgos.</p>' }
$htmlNoAlc   = if ($noAlcanzados.Count) { ($noAlcanzados | ForEach-Object { [pscustomobject]@{ Equipo = $_ } } | ConvertTo-Html -Fragment) } else { '<p>Ninguno.</p>' }
$html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Barrido Grandoreiro</title>$css</head><body>
<h1>Barrido de indicios de Grandoreiro</h1>
<p class="meta">Generado: $(Get-Date -Format 'dd/MM/yyyy HH:mm') &middot; Ventana de archivos recientes: $Dias dias &middot; Solo lectura, no se modifico nada</p>
$kpis
<h2>Resumen por equipo</h2>$htmlResumen
<h2>Hallazgos (Alta primero)</h2>$htmlDetalle
<h2>Equipos no alcanzados</h2>$htmlNoAlc
</body></html>
"@
$html | Out-File (Join-Path $Salida 'reporte.html') -Encoding UTF8

# ---- Consola ----
Write-Host ''
Write-Host '================ RESUMEN POR EQUIPO ================' -ForegroundColor Yellow
$resumen | Format-Table -AutoSize
$altas = @($resultados | Where-Object { $_.Severidad -eq 'Alta' })
if ($altas.Count) {
    Write-Host "=========== HALLAZGOS DE SEVERIDAD ALTA ($($altas.Count)) ===========" -ForegroundColor Red
    $altas | Format-Table Equipo, Categoria, Ruta -AutoSize -Wrap
}
else {
    Write-Host 'No hay hallazgos de severidad Alta.' -ForegroundColor Green
}
if ($noAlcanzados.Count) {
    Write-Host "Equipos no alcanzados ($($noAlcanzados.Count)): $($noAlcanzados -join ', ')" -ForegroundColor DarkYellow
}
Write-Host ''
Write-Host "Resultados en: $Salida" -ForegroundColor Cyan
Write-Host '  - resumen_por_equipo.csv, reporte.html y el CSV de hallazgos con el detalle completo'
