[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SetupExe,
    [Parameter(Mandatory)][string]$StageDir,
    [string]$Makensis,
    [string]$LegacySetupExe
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$SetupExe = (Get-Item -LiteralPath $SetupExe).FullName
$StageDir = (Get-Item -LiteralPath $StageDir).FullName
if ($LegacySetupExe) { $LegacySetupExe = (Get-Item -LiteralPath $LegacySetupExe).FullName }
if (!$Makensis -and !$LegacySetupExe) { $Makensis = (Get-Command makensis.exe).Source }
$files = @(Get-ChildItem -LiteralPath $StageDir -File -Recurse -Force | ForEach-Object {
    $_.FullName.Substring($StageDir.Length).TrimStart('\')
})
foreach ($required in 'whodis-gui.exe', 'whodis-gui-engine.exe') {
    if ($files -notcontains $required) { throw "Missing $required in $StageDir" }
}
if (!(Test-Path -LiteralPath "$StageDir/platforms" -PathType Container)) { throw 'Missing staged platforms directory' }
$dirs = @(Get-ChildItem -LiteralPath $StageDir -Directory -Recurse -Force | ForEach-Object {
    $_.FullName.Substring($StageDir.Length).TrimStart('\')
})
$work = Join-Path ([IO.Path]::GetTempPath()) "Whodis installer test $([guid]::NewGuid())"
$canary = Join-Path $work 'legacy-invoked'
$programGroup = Join-Path ([Environment]::GetFolderPath('Programs')) 'Whodis'
$hadGroup = Test-Path -LiteralPath $programGroup -PathType Container
$links = @((Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Whodis.lnk'),
           (Join-Path $programGroup 'Whodis.lnk'))
$keys = @('Software\Whodis', 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Whodis')

function Invoke-Setup([string]$Exe, [string]$Arguments) {
    # NSIS requires /D= last and unquoted, including when the directory contains spaces.
    $process = Start-Process -FilePath $Exe -ArgumentList $Arguments -WorkingDirectory $work -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "$Exe exited with code $($process.ExitCode)" }
}

function Add-UnrelatedFiles($Directory, $Names) {
    $hashes = @{}
    foreach ($name in $Names) {
        $path = Join-Path $Directory $name
        [IO.Directory]::CreateDirectory((Split-Path $path)) | Out-Null
        [IO.File]::WriteAllText($path, "preserve $name")
        $hashes[$name] = (Get-FileHash -LiteralPath $path).Hash
    }
    return $hashes
}

function Assert-UnrelatedFiles($Directory, $Hashes) {
    foreach ($name in $Hashes.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $Directory $name)).Hash -ne $Hashes[$name]) {
            throw "Installer changed unrelated file $name in $Directory"
        }
    }
}

function Test-NewSetup($Directory, $Unrelated) {
    Invoke-Setup $SetupExe "/S /D=$Directory"
    if (Test-Path -LiteralPath $canary) { throw 'Setup invoked the destructive legacy uninstaller' }
    foreach ($name in ($files + 'Uninstall.exe')) {
        if (!(Test-Path -LiteralPath (Join-Path $Directory $name) -PathType Leaf)) {
            throw "Setup did not install $name in $Directory"
        }
    }
    foreach ($link in $links) {
        if (!(Test-Path -LiteralPath $link -PathType Leaf)) { throw "Setup did not create $link" }
    }
    $registration = $hkcu.OpenSubKey($keys[1])
    if (!$registration) { throw 'Setup did not register the uninstaller' }
    try {
        foreach ($name in 'NoModify', 'NoRepair') {
            if ($registration.GetValue($name) -ne 1 -or $registration.GetValueKind($name) -ne 'DWord') {
                throw "Expected DWORD $name=1 in uninstall registration"
            }
        }
    } finally { $registration.Dispose() }
    Assert-UnrelatedFiles $Directory $Unrelated
}

function Test-Uninstall($Directory, $Unrelated, [switch]$PreserveSetting) {
    if ($PreserveSetting) {
        $settings = $hkcu.OpenSubKey($keys[0], $true)
        try { $settings.SetValue('Unrelated', 'keep me') } finally { $settings.Dispose() }
    }
    # _?= disables NSIS self-copy. Run a detached copy so the installed
    # executable can be deleted and the process we wait on performs the uninstall.
    $copy = Join-Path $work 'uninstall-test.exe'
    Copy-Item -LiteralPath (Join-Path $Directory 'Uninstall.exe') -Destination $copy -Force
    Invoke-Setup $copy "/S _?=$Directory"
    foreach ($name in ($files + 'Uninstall.exe')) {
        if (Test-Path -LiteralPath (Join-Path $Directory $name)) { throw "Uninstall left $name in $Directory" }
    }
    foreach ($name in $dirs) {
        $path = Join-Path $Directory $name
        if ((Test-Path -LiteralPath $path) -and !(Get-ChildItem -LiteralPath $path -Force)) {
            throw "Uninstall left an empty directory at $path"
        }
    }
    Assert-UnrelatedFiles $Directory $Unrelated
    foreach ($link in $links) {
        if (Test-Path -LiteralPath $link) { throw "Uninstall left shortcut $link" }
    }
    if (Test-RegistryKey $keys[1]) { throw 'Uninstall left its registration' }
    if ($PreserveSetting) {
        $settings = $hkcu.OpenSubKey($keys[0])
        if (!$settings) { throw 'Uninstall removed unrelated settings' }
        try {
            if ($settings.GetValue('Unrelated') -ne 'keep me' -or $null -ne $settings.GetValue('InstallDir')) {
                throw 'Uninstall did not preserve just the unrelated setting'
            }
        } finally { $settings.Dispose() }
        # Reset the isolated key before testing an install with no other settings.
        $hkcu.DeleteSubKey($keys[0])
    } elseif (Test-RegistryKey $keys[0]) { throw 'Uninstall left the empty application key' }
}

function New-LegacyFixture {
    $script = Join-Path $work 'legacy.nsi'
    $exe = Join-Path $work 'legacy-setup.exe'
    Set-Content -LiteralPath "$work/fixture.txt" -Value 'legacy application'
    Set-Content -LiteralPath $script -Encoding ascii -Value @'
Unicode true
RequestExecutionLevel user
Name "Whodis v2.5.6 fixture"
OutFile "legacy-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Whodis"
InstallDirRegKey HKCU "Software\Whodis" "InstallDir"
Section
  SetOutPath "$INSTDIR"
  File /oname=whodis-gui.exe "fixture.txt"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Whodis" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Whodis" "DisplayVersion" "2.5.6"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Whodis" "UninstallString" '"$INSTDIR\Uninstall.exe"'
SectionEnd
Section "Uninstall"
  FileOpen $0 "$INSTDIR\..\legacy-invoked" w
  FileWrite $0 "invoked"
  FileClose $0
  SetOutPath "$TEMP"
  RMDir /r "$INSTDIR"
SectionEnd
'@
    & $Makensis $script | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Legacy fixture compilation failed ($LASTEXITCODE)" }
    return $exe
}

function Test-Upgrade($OldSetup, $Directory) {
    Invoke-Setup $OldSetup "/S /D=$Directory"
    $uninstaller = Join-Path $Directory 'Uninstall.exe'
    $oldHash = (Get-FileHash -LiteralPath $uninstaller).Hash
    $registration = $hkcu.OpenSubKey($keys[1])
    try {
        if (!$registration -or $registration.GetValue('DisplayVersion') -ne '2.5.6') {
            throw 'Expected a registered v2.5.6 installation before upgrade'
        }
    } finally {
        if ($registration) { $registration.Dispose() }
    }
    $unrelated = Add-UnrelatedFiles $Directory @('unrelated.txt', 'unrelated folder\notes.txt')
    Test-NewSetup $Directory $unrelated
    if ((Get-FileHash -LiteralPath $uninstaller).Hash -eq $oldHash) { throw 'Setup left the legacy uninstaller in place' }
    Test-Uninstall $Directory $unrelated
    if (Test-Path -LiteralPath $canary) { throw 'Legacy uninstaller invocation detected' }
}

function Invoke-RegistryTool([string[]]$Arguments) {
    & reg.exe @Arguments /reg:32 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "reg.exe $Arguments failed ($LASTEXITCODE)" }
}

# NSIS uses the 32-bit registry view. Detach existing registration before
# launching either installer, including when testing an upgrade on a developer PC.
$hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry32')
function Test-RegistryKey($Path) {
    $key = $hkcu.OpenSubKey($Path)
    if ($null -eq $key) { return $false }
    $key.Dispose()
    return $true
}

$restore = $false
[IO.Directory]::CreateDirectory($work) | Out-Null
try {
    if ($Makensis) { $fixture = New-LegacyFixture }
    for ($i = 0; $i -lt $keys.Count; $i++) {
        if (Test-RegistryKey $keys[$i]) {
            Invoke-RegistryTool @('export', "HKCU\$($keys[$i])", (Join-Path $work "key$i.reg"), '/y')
        }
    }
    for ($i = 0; $i -lt $links.Count; $i++) {
        if (Test-Path -LiteralPath $links[$i]) { Copy-Item -LiteralPath $links[$i] -Destination "$work/link$i.lnk" }
    }

    $restore = $true
    foreach ($key in $keys) {
        if (Test-RegistryKey $key) { Invoke-RegistryTool @('delete', "HKCU\$key", '/f') }
    }
    foreach ($link in $links) {
        if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link -Force }
    }

    $shared = Join-Path $work 'fresh shared directory'
    $names = @('unrelated.txt', 'unrelated folder\notes.txt', 'platforms\unrelated.txt', 'bin\whodis.exe')
    $unrelated = Add-UnrelatedFiles $shared $names
    Test-NewSetup $shared $unrelated
    Test-Uninstall $shared $unrelated -PreserveSetting

    $clean = Join-Path $work 'fresh empty directory'
    [IO.Directory]::CreateDirectory($clean) | Out-Null
    Test-NewSetup $clean @{}
    Test-Uninstall $clean @{}
    if (Test-Path -LiteralPath $clean) { throw "Uninstall left the clean install directory at $clean" }

    if ($Makensis) { Test-Upgrade $fixture (Join-Path $work 'fixture upgrade') }
    if ($LegacySetupExe) { Test-Upgrade $LegacySetupExe (Join-Path $work 'v2.5.6 upgrade') }
} finally {
    $failures = @()
    if ($restore) {
        for ($i = 0; $i -lt $keys.Count; $i++) {
            try {
                if (Test-RegistryKey $keys[$i]) { Invoke-RegistryTool @('delete', "HKCU\$($keys[$i])", '/f') }
                $backup = Join-Path $work "key$i.reg"
                if (Test-Path -LiteralPath $backup) { Invoke-RegistryTool @('import', $backup) }
            } catch { $failures += $_ }
        }
        for ($i = 0; $i -lt $links.Count; $i++) {
            try {
                if (Test-Path -LiteralPath $links[$i]) { Remove-Item -LiteralPath $links[$i] -Force }
                if (Test-Path -LiteralPath "$work/link$i.lnk") {
                    [IO.Directory]::CreateDirectory((Split-Path $links[$i])) | Out-Null
                    Copy-Item -LiteralPath "$work/link$i.lnk" -Destination $links[$i]
                }
            } catch { $failures += $_ }
        }
        try {
            if ($hadGroup) { [IO.Directory]::CreateDirectory($programGroup) | Out-Null }
            elseif ([IO.Directory]::Exists($programGroup)) { [IO.Directory]::Delete($programGroup) }
        } catch { $failures += $_ }
    }
    $hkcu.Dispose()
    if ($failures.Count) { throw "Restoration failed. Backups retained in $work. $failures" }
    Remove-Item -LiteralPath $work -Recurse -Force
}
Write-Host 'Windows installer regression checks passed.'
