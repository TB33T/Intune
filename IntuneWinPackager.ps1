<#
.SYNOPSIS
  Intune Win32 Content Prep Tool - GUI + command line (replacement for IntuneWinAppUtil.exe).

.DESCRIPTION
  No parameters  -> opens the GUI.
  -c/-s/-o       -> packages a folder into <setup>.intunewin (same switches as IntuneWinAppUtil.exe).
  -u             -> unpacks an .intunewin back into its source files.
  -q             -> quiet / non-interactive (fails instead of prompting).

.EXAMPLE
  .\IntuneWinPackager.ps1
  .\IntuneWinPackager.ps1 -c C:\src\app -s setup.exe -o C:\out -q
  .\IntuneWinPackager.ps1 -u C:\out\setup.intunewin -o C:\unpacked
#>
[CmdletBinding()]
param(
    [Alias('c')][string]$SourceFolder,
    [Alias('s')][string]$SetupFile,
    [Alias('o')][string]$OutputFolder,
    [Alias('u')][string]$Unpack,
    [Alias('q')][switch]$Quiet
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- engine ----
# Kept as a scriptblock so the GUI can load it into a background runspace.
$Engine = {
    $ErrorActionPreference = 'Stop'
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

    function Log([string]$m) {
        if ($Q) { $Q.Enqueue($m) } else { Write-Host $m }
    }

    function Get-MsiProp($db, [string]$name) {
        try {
            $v = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='$name'"))
            $v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null) | Out-Null
            $r = $v.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $v, $null)
            if ($r) { return [string]$r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, 1) }
        } catch {}
        return ''
    }

    function Get-MsiXml([string]$path) {
        try {
            $wi = New-Object -ComObject WindowsInstaller.Installer
            $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($path, 0))
            $e = { param($x) [Security.SecurityElement]::Escape($x) }
            return @"

  <MsiInfo>
    <MsiProductCode>$(& $e (Get-MsiProp $db 'ProductCode'))</MsiProductCode>
    <MsiProductVersion>$(& $e (Get-MsiProp $db 'ProductVersion'))</MsiProductVersion>
    <MsiPackageCode></MsiPackageCode>
    <MsiUpgradeCode>$(& $e (Get-MsiProp $db 'UpgradeCode'))</MsiUpgradeCode>
    <MsiExecutionContext>Any</MsiExecutionContext>
    <MsiRequiresLogon>false</MsiRequiresLogon>
    <MsiRequiresReboot>false</MsiRequiresReboot>
    <MsiIsMachineInstall>true</MsiIsMachineInstall>
    <MsiIsUserInstall>false</MsiIsUserInstall>
    <MsiIncludesServices>false</MsiIncludesServices>
    <MsiContainsSystemRegistryKeys>false</MsiContainsSystemRegistryKeys>
    <MsiContainsSystemFolders>false</MsiContainsSystemFolders>
    <MsiPublisher>$(& $e (Get-MsiProp $db 'Manufacturer'))</MsiPublisher>
  </MsiInfo>
"@
        } catch { Log "Note: could not read MSI properties ($($_.Exception.Message))"; return '' }
    }

    function New-IntuneWin {
        param([string]$Src, [string]$Setup, [string]$Out)

        if (-not (Test-Path -LiteralPath $Src -PathType Container)) { throw "Source folder not found: $Src" }
        $Src = (Resolve-Path -LiteralPath $Src).Path.TrimEnd('\')
        $setupPath = if ([IO.Path]::IsPathRooted($Setup)) { $Setup } else { Join-Path $Src $Setup }
        if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) { throw "Setup file not found: $setupPath" }
        $setupPath = (Resolve-Path -LiteralPath $setupPath).Path
        if (-not $setupPath.StartsWith($Src + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'The setup file must be inside the source folder.' }
        $rel = $setupPath.Substring($Src.Length + 1)

        New-Item -ItemType Directory -Force -Path $Out | Out-Null
        $Out = (Resolve-Path -LiteralPath $Out).Path
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp | Out-Null

        try {
            $plain = Join-Path $tmp 'plain.zip'
            $enc = Join-Path $tmp 'IntunePackage.intunewin'

            Log 'Compressing source folder...'
            [IO.Compression.ZipFile]::CreateFromDirectory($Src, $plain, [IO.Compression.CompressionLevel]::Optimal, $false)

            $key = New-Object byte[] 32; $macKey = New-Object byte[] 32; $iv = New-Object byte[] 16
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            $rng.GetBytes($key); $rng.GetBytes($macKey); $rng.GetBytes($iv)

            Log 'Hashing...'
            $fs = [IO.File]::OpenRead($plain)
            try { $size = $fs.Length; $digest = [Security.Cryptography.SHA256]::Create().ComputeHash($fs) } finally { $fs.Dispose() }

            Log 'Encrypting (AES-256-CBC)...'
            $aes = [Security.Cryptography.Aes]::Create()
            $aes.Key = $key; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
            $inStream = [IO.File]::OpenRead($plain)
            $outStream = [IO.File]::Create($enc)
            try {
                $outStream.Write((New-Object byte[] 32), 0, 32)   # HMAC placeholder
                $outStream.Write($iv, 0, 16)
                $cs = New-Object Security.Cryptography.CryptoStream($outStream, $aes.CreateEncryptor(), 'Write')
                $inStream.CopyTo($cs, 1048576)
                $cs.FlushFinalBlock()
                $cs.Dispose()
            } finally { $inStream.Dispose(); $outStream.Dispose() }

            Log 'Computing HMAC...'
            $fs = [IO.File]::Open($enc, 'Open', 'ReadWrite')
            try {
                $fs.Position = 32
                $mac = [Security.Cryptography.HMACSHA256]::new($macKey).ComputeHash($fs)
                $fs.Position = 0
                $fs.Write($mac, 0, 32)
            } finally { $fs.Dispose() }

            $esc = { param($x) [Security.SecurityElement]::Escape($x) }
            $msi = ''
            if ($rel -like '*.msi') { $msi = Get-MsiXml $setupPath }
            $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<ApplicationInfo xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ToolVersion="1.8.4.0">
  <Name>$(& $esc $rel)</Name>
  <UnencryptedContentSize>$size</UnencryptedContentSize>
  <FileName>IntunePackage.intunewin</FileName>
  <SetupFile>$(& $esc $rel)</SetupFile>
  <EncryptionInfo>
    <EncryptionKey>$([Convert]::ToBase64String($key))</EncryptionKey>
    <MacKey>$([Convert]::ToBase64String($macKey))</MacKey>
    <InitializationVector>$([Convert]::ToBase64String($iv))</InitializationVector>
    <Mac>$([Convert]::ToBase64String($mac))</Mac>
    <ProfileIdentifier>ProfileVersion1</ProfileIdentifier>
    <FileDigest>$([Convert]::ToBase64String($digest))</FileDigest>
    <FileDigestAlgorithm>SHA256</FileDigestAlgorithm>
  </EncryptionInfo>$msi
</ApplicationInfo>
"@
            Log 'Writing package...'
            $final = Join-Path $Out ([IO.Path]::GetFileNameWithoutExtension($rel) + '.intunewin')
            if (Test-Path -LiteralPath $final) { Remove-Item -LiteralPath $final -Force }
            $zf = [IO.File]::Create($final)
            $za = New-Object IO.Compression.ZipArchive($zf, 'Create')
            try {
                $e1 = $za.CreateEntry('IntuneWinPackage/Contents/IntunePackage.intunewin', 'NoCompression')
                $s1 = $e1.Open(); $r1 = [IO.File]::OpenRead($enc)
                try { $r1.CopyTo($s1, 1048576) } finally { $r1.Dispose(); $s1.Dispose() }
                $e2 = $za.CreateEntry('IntuneWinPackage/Metadata/Detection.xml')
                $s2 = $e2.Open()
                try { $b = [Text.UTF8Encoding]::new($false).GetBytes($xml); $s2.Write($b, 0, $b.Length) } finally { $s2.Dispose() }
            } finally { $za.Dispose(); $zf.Dispose() }

            Log "SUCCESS: $final"
            Log ('Size: {0:N1} MB' -f ((Get-Item -LiteralPath $final).Length / 1MB))
        } finally {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    function Expand-IntuneWin {
        param([string]$File, [string]$Out)

        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw "File not found: $File" }
        $File = (Resolve-Path -LiteralPath $File).Path
        New-Item -ItemType Directory -Force -Path $Out | Out-Null
        $Out = (Resolve-Path -LiteralPath $Out).Path
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp | Out-Null

        try {
            Log 'Reading package...'
            $za = [IO.Compression.ZipFile]::OpenRead($File)
            try {
                $det = $za.Entries | Where-Object { $_.FullName -like '*Detection.xml' } | Select-Object -First 1
                if (-not $det) { throw 'Detection.xml not found - not a valid .intunewin file.' }
                $sr = New-Object IO.StreamReader($det.Open())
                try { [xml]$xml = $sr.ReadToEnd() } finally { $sr.Dispose() }
                $info = $xml.ApplicationInfo
                $ei = $info.EncryptionInfo
                $inner = $za.Entries | Where-Object { $_.FullName -like "*Contents/$($info.FileName)" } | Select-Object -First 1
                if (-not $inner) { throw 'Encrypted content not found in package.' }
                $encFile = Join-Path $tmp 'enc.bin'
                $os = [IO.File]::Create($encFile); $is = $inner.Open()
                try { $is.CopyTo($os, 1048576) } finally { $is.Dispose(); $os.Dispose() }
            } finally { $za.Dispose() }

            $key = [Convert]::FromBase64String($ei.EncryptionKey)
            $macKey = [Convert]::FromBase64String($ei.MacKey)
            $iv = [Convert]::FromBase64String($ei.InitializationVector)

            Log 'Verifying HMAC...'
            $fs = [IO.File]::OpenRead($encFile)
            try {
                $stored = New-Object byte[] 32
                [void]$fs.Read($stored, 0, 32)
                $calc = [Security.Cryptography.HMACSHA256]::new($macKey).ComputeHash($fs)
            } finally { $fs.Dispose() }
            if ([Convert]::ToBase64String($stored) -ne [Convert]::ToBase64String($calc)) { throw 'HMAC check failed - package is corrupt or tampered with.' }

            Log 'Decrypting...'
            $aes = [Security.Cryptography.Aes]::Create()
            $aes.Key = $key; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
            $plain = Join-Path $tmp 'plain.zip'
            $fs = [IO.File]::OpenRead($encFile)
            $ps = [IO.File]::Create($plain)
            try {
                $fs.Position = 48   # 32 HMAC + 16 IV
                $cs = New-Object Security.Cryptography.CryptoStream($fs, $aes.CreateDecryptor(), 'Read')
                $cs.CopyTo($ps, 1048576)
            } finally { $ps.Dispose(); $fs.Dispose() }

            $dest = Join-Path $Out ([IO.Path]::GetFileNameWithoutExtension($File))
            if (Test-Path -LiteralPath $dest) { throw "Destination already exists: $dest" }
            Log 'Extracting files...'
            [IO.Compression.ZipFile]::ExtractToDirectory($plain, $dest)
            Log "SUCCESS: $dest"
            Log "Setup file: $($info.SetupFile)"
        } finally {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
. $Engine

# ------------------------------------------------------------------- GUI ----
function Show-Gui {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object Windows.Forms.Form
    $form.Text = 'Intune Win32 Content Prep Tool'
    $form.Size = New-Object Drawing.Size(700, 560)
    $form.MinimumSize = New-Object Drawing.Size(600, 480)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object Drawing.Font('Segoe UI', 9)

    $tabs = New-Object Windows.Forms.TabControl
    $tabs.Dock = 'Top'; $tabs.Height = 190
    $pgPack = New-Object Windows.Forms.TabPage 'Create package'
    $pgUnpack = New-Object Windows.Forms.TabPage 'Unpack package'
    $tabs.TabPages.AddRange(@($pgPack, $pgUnpack))

    function Add-Field($page, [string]$text, [int]$y, [string]$mode) {
        $l = New-Object Windows.Forms.Label
        $l.Text = $text; $l.Left = 10; $l.Top = $y + 4; $l.Width = 115
        $t = New-Object Windows.Forms.TextBox
        $t.Left = 130; $t.Top = $y; $t.Width = 430; $t.Anchor = 'Top,Left,Right'
        $b = New-Object Windows.Forms.Button
        $b.Text = 'Browse...'; $b.Left = 570; $b.Top = $y - 1; $b.Width = 85; $b.Anchor = 'Top,Right'
        $b.Tag = @{ T = $t; M = $mode }
        $b.Add_Click({
            param($s, $e)
            $tb = $s.Tag.T
            switch ($s.Tag.M) {
                'folder' {
                    $d = New-Object Windows.Forms.FolderBrowserDialog
                    if ($tb.Text -and (Test-Path -LiteralPath $tb.Text)) { $d.SelectedPath = $tb.Text }
                    if ($d.ShowDialog() -eq 'OK') { $tb.Text = $d.SelectedPath }
                }
                'setup' {
                    $d = New-Object Windows.Forms.OpenFileDialog
                    $src = $script:txSrc.Text.Trim().TrimEnd('\')
                    if ($src -and (Test-Path -LiteralPath $src)) { $d.InitialDirectory = $src }
                    if ($d.ShowDialog() -eq 'OK') {
                        $p = $d.FileName
                        if ($src -and $p.StartsWith($src + '\', [StringComparison]::OrdinalIgnoreCase)) { $p = $p.Substring($src.Length + 1) }
                        $tb.Text = $p
                    }
                }
                'file' {
                    $d = New-Object Windows.Forms.OpenFileDialog
                    $d.Filter = 'Intune packages (*.intunewin)|*.intunewin|All files|*.*'
                    if ($d.ShowDialog() -eq 'OK') { $tb.Text = $d.FileName }
                }
            }
        })
        $page.Controls.AddRange(@($l, $t, $b))
        return $t
    }

    $script:txSrc = Add-Field $pgPack 'Source folder' 20 'folder'
    $script:txSetup = Add-Field $pgPack 'Setup file' 55 'setup'
    $script:txOut = Add-Field $pgPack 'Output folder' 90 'folder'
    $script:txPkg = Add-Field $pgUnpack '.intunewin file' 20 'file'
    $script:txDest = Add-Field $pgUnpack 'Extract to folder' 55 'folder'

    $btnPack = New-Object Windows.Forms.Button
    $btnPack.Text = 'Create .intunewin'; $btnPack.Left = 130; $btnPack.Top = 128; $btnPack.Width = 150; $btnPack.Height = 30
    $btnUnpack = New-Object Windows.Forms.Button
    $btnUnpack.Text = 'Unpack'; $btnUnpack.Left = 130; $btnUnpack.Top = 93; $btnUnpack.Width = 150; $btnUnpack.Height = 30
    $pgPack.Controls.Add($btnPack); $pgUnpack.Controls.Add($btnUnpack)

    $bar = New-Object Windows.Forms.ProgressBar
    $bar.Dock = 'Top'; $bar.Height = 8; $bar.Style = 'Continuous'

    $script:log = New-Object Windows.Forms.TextBox
    $script:log.Multiline = $true; $script:log.ReadOnly = $true; $script:log.ScrollBars = 'Vertical'
    $script:log.Dock = 'Fill'; $script:log.Font = New-Object Drawing.Font('Consolas', 9)

    $btnOpen = New-Object Windows.Forms.Button
    $btnOpen.Text = 'Open output folder'; $btnOpen.Dock = 'Bottom'; $btnOpen.Height = 30
    $btnOpen.Add_Click({
        $p = if ($tabs.SelectedIndex -eq 0) { $script:txOut.Text } else { $script:txDest.Text }
        if ($p -and (Test-Path -LiteralPath $p)) { Start-Process explorer.exe -ArgumentList "`"$p`"" }
    })

    $form.Controls.Add($script:log)
    $form.Controls.Add($btnOpen)
    $form.Controls.Add($bar)
    $form.Controls.Add($tabs)

    $script:queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    $script:ps = $null; $script:handle = $null

    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 200
    $timer.Add_Tick({
        $m = $null
        while ($script:queue.TryDequeue([ref]$m)) { $script:log.AppendText($m + "`r`n") }
        if ($script:handle -and $script:handle.IsCompleted) {
            $timer.Stop()
            try { [void]$script:ps.EndInvoke($script:handle) }
            catch {
                $msg = $_.Exception.Message
                if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
                $script:log.AppendText("ERROR: $msg`r`n")
            }
            $script:ps.Runspace.Dispose(); $script:ps.Dispose()
            $script:handle = $null
            $bar.Style = 'Continuous'
            $btnPack.Enabled = $true; $btnUnpack.Enabled = $true
        }
    })

    function Start-Work([string]$cmd, [hashtable]$params) {
        $script:log.Clear()
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = 'STA'; $rs.Open()
        $rs.SessionStateProxy.SetVariable('Q', $script:queue)
        $script:ps = [powershell]::Create()
        $script:ps.Runspace = $rs
        [void]$script:ps.AddScript($Engine.ToString(), $false)
        [void]$script:ps.AddStatement().AddCommand($cmd)
        foreach ($k in $params.Keys) { [void]$script:ps.AddParameter($k, $params[$k]) }
        $btnPack.Enabled = $false; $btnUnpack.Enabled = $false
        $bar.Style = 'Marquee'
        $script:handle = $script:ps.BeginInvoke()
        $timer.Start()
    }

    $btnPack.Add_Click({
        if (-not ($script:txSrc.Text.Trim() -and $script:txSetup.Text.Trim() -and $script:txOut.Text.Trim())) {
            [void][Windows.Forms.MessageBox]::Show('Please fill in source folder, setup file and output folder.', 'Missing input'); return
        }
        Start-Work 'New-IntuneWin' @{ Src = $script:txSrc.Text.Trim(); Setup = $script:txSetup.Text.Trim(); Out = $script:txOut.Text.Trim() }
    })
    $btnUnpack.Add_Click({
        if (-not ($script:txPkg.Text.Trim() -and $script:txDest.Text.Trim())) {
            [void][Windows.Forms.MessageBox]::Show('Please choose the .intunewin file and a destination folder.', 'Missing input'); return
        }
        Start-Work 'Expand-IntuneWin' @{ File = $script:txPkg.Text.Trim(); Out = $script:txDest.Text.Trim() }
    })

    [void]$form.ShowDialog()
}

# ------------------------------------------------------------------- main ---
if ($Unpack) {
    if (-not $OutputFolder) { if ($Quiet) { throw 'Output folder (-o) required.' } else { $OutputFolder = Read-Host 'Please specify the folder to extract to' } }
    Expand-IntuneWin -File $Unpack -Out $OutputFolder
}
elseif ($SourceFolder -or $SetupFile -or $OutputFolder) {
    if (-not $SourceFolder) { if ($Quiet) { throw 'Source folder (-c) required.' } else { $SourceFolder = Read-Host 'Please specify the source folder' } }
    if (-not $SetupFile)    { if ($Quiet) { throw 'Setup file (-s) required.' }    else { $SetupFile = Read-Host 'Please specify the setup file' } }
    if (-not $OutputFolder) { if ($Quiet) { throw 'Output folder (-o) required.' } else { $OutputFolder = Read-Host 'Please specify the output folder' } }
    New-IntuneWin -Src $SourceFolder -Setup $SetupFile -Out $OutputFolder
}
else {
    Show-Gui
}
