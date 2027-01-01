# Desinstalador de Aegis para la cuenta actual. No requiere elevación.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$mutex = $null
$created = $false
function Show-Message([string]$text, [string]$kind = 'Information') {
    [void][System.Windows.Forms.MessageBox]::Show($text, 'Aegis', 'OK', $kind)
}
function Assert-NoReparse([string]$path) {
    $item = Get-Item -LiteralPath $path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Se encontró un enlace o punto de montaje: $path. No se eliminará."
    }
    if ($item.PSIsContainer) {
        foreach ($child in (Get-ChildItem -LiteralPath $path -Force)) {
            Assert-NoReparse $child.FullName
        }
    }
}
try {
    $root = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Programs\Aegis'))
    $expectedScript = Join-Path $root 'Desinstalar_Aegis.ps1'
    if ([IO.Path]::GetFullPath($PSCommandPath) -ine $expectedScript) {
        throw 'Ejecuta el desinstalador desde la instalación registrada de Aegis.'
    }
    $markerPath = Join-Path $root '.aegis-install.json'
    if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) {
        throw 'No se encontró una instalación identificada de Aegis. No se eliminará ninguna carpeta.'
    }
    $marker = Get-Content -LiteralPath $markerPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($marker.app_id -cne 'Aegis.CarlitosOrig' -or $marker.install_path -ine $root) {
        throw 'La identidad de la instalación no coincide. No se eliminará nada.'
    }
    $mutex = [System.Threading.Mutex]::new($false, 'Local\Aegis.CarlitosOrig.Distribution', [ref]$created)
    if (-not $created) {
        throw 'Aegis está abierto o hay otra instalación en curso. Elige Salir de Aegis en la bandeja y vuelve a intentarlo.'
    }
    $answer = [System.Windows.Forms.MessageBox]::Show(
        "¿Desinstalar Aegis?`n`nSe eliminará la beta de esta cuenta y sus accesos. Se conservarán los registros, preferencias, credenciales, la Alpha y los cambios manuales de seguridad.", 
        'Desinstalar Aegis', 'YesNo', 'Question', 'Button2')
    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { exit 0 }

    # Se comprueba el árbol antes de eliminarlo para no seguir enlaces a otros datos.
    Assert-NoReparse $root
    Set-Location -LiteralPath $env:TEMP
    [Environment]::CurrentDirectory = $env:TEMP

    $uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Aegis.CarlitosOrig'
    if (Test-Path -LiteralPath $uninstallKey) {
        $registration = Get-ItemProperty -LiteralPath $uninstallKey
        if ($registration.InstallLocation -ine $root -or $registration.Publisher -cne 'CarlitosOrig') {
            throw 'La entrada de desinstalación no coincide con esta instalación.'
        }
    }
    # Solo se elimina el inicio automático si apunta exactamente a esta beta.
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    if (Test-Path -LiteralPath $runKey) {
        $run = Get-ItemProperty -LiteralPath $runKey
        $property = $run.PSObject.Properties['Aegis Security Monitor']
        if ($null -ne $property -and $marker.startup_commands -ccontains [string]$property.Value) {
            Remove-ItemProperty -LiteralPath $runKey -Name 'Aegis Security Monitor'
        }
    }

    # Quitar únicamente accesos que todavía apuntan a esta instalación.
    $folder = Join-Path ([Environment]::GetFolderPath('Programs')) 'Aegis (CarlitosOrig)'
    if (Test-Path -LiteralPath $folder -PathType Container) {
        $folderItem = Get-Item -LiteralPath $folder -Force
        if (($folderItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            $shell = New-Object -ComObject WScript.Shell
            $launch = Join-Path $folder 'Aegis.lnk'
            if (Test-Path -LiteralPath $launch -PathType Leaf) {
                $link = $shell.CreateShortcut($launch)
                if (($link.TargetPath -ieq (Join-Path $root '.venv\Scripts\pythonw.exe') -and
                    $link.Arguments -eq ('"' + (Join-Path $root 'app\main.py') + '"')) -or
                    ($link.TargetPath -ieq (Join-Path $root 'Aegis.exe') -and
                    [string]::IsNullOrEmpty($link.Arguments))) {
                    Remove-Item -LiteralPath $launch -Force
                }
            }
            $remove = Join-Path $folder 'Desinstalar Aegis.lnk'
            if (Test-Path -LiteralPath $remove -PathType Leaf) {
                $link = $shell.CreateShortcut($remove)
                if ($link.TargetPath -ieq (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -and
                    $link.Arguments -eq ('-NoProfile -ExecutionPolicy Bypass -File "' + $expectedScript + '"')) {
                    Remove-Item -LiteralPath $remove -Force
                }
            }
            if (@(Get-ChildItem -LiteralPath $folder -Force).Count -eq 0) {
                Remove-Item -LiteralPath $folder -Force
            }
        }
    }

    # Mantener el marcador y el desinstalador hasta retirar el resto, para poder reintentar.
    foreach ($item in (Get-ChildItem -LiteralPath $root -Force)) {
        if ($item.Name -notin @('.aegis-install.json', 'Desinstalar_Aegis.ps1')) {
            Remove-Item -LiteralPath $item.FullName -Recurse -Force
        }
    }
    if (Test-Path -LiteralPath $uninstallKey) {
        Remove-Item -LiteralPath $uninstallKey -Force
    }
    Remove-Item -LiteralPath $expectedScript -Force
    Remove-Item -LiteralPath $markerPath -Force
    Remove-Item -LiteralPath $root -Force
    Show-Message 'Aegis Beta se ha desinstalado. Tus datos locales y cambios manuales de seguridad se conservaron.'
    exit 0
} catch {
    Show-Message ("No se completó la desinstalación: " + $_.Exception.Message + "`nNo se han eliminado los datos locales de Atlas.") 'Error'
    exit 1
} finally {
    if ($null -ne $mutex) { $mutex.Dispose() }
}
