#requires -Version 5.1
<#
.SYNOPSIS
Check and install the applicable NemesIIS System.Web patch on a local IIS host.

.DESCRIPTION
Run this standalone script as SYSTEM in native x64 Windows PowerShell. Started
from 32-bit PowerShell on 64-bit Windows (common with RMM agents), it relaunches
itself in native PowerShell with the same parameters.
It checks IIS registration, System.Web.dll in the Framework folders and global
assembly caches, the System.Web loaded by running IIS worker processes, and
Windows servicing restart flags. By default, a confirmed
below-baseline finding triggers a download of the applicable pinned Microsoft
packages and Windows servicing immediately in the same job. It scans again
after attempted servicing and writes one compact JSON summary.

Automatic installation uses a pinned package map for x64 builds 14393, 17763,
19045, 26100 and 26200. Other recognized builds can still be audited. Uses
Windows PowerShell, Microsoft Update Catalog HTTPS access, and inbox Windows
servicing tools. It requires local administrator or SYSTEM for installation.
If used, the NinjaOne Text field requires Automation write access.

.PARAMETER Install
Install applicable packages when the scan finds a below-baseline file. Enabled
by default. Existing jobs that pass -Install can keep that switch. Use -WhatIf
to preview the plan without downloads, servicing, restarts, or field updates.

.PARAMETER AuditOnly
Check local patch evidence without downloading or installing updates. Overrides
-Install. An explicitly requested NinjaOne custom field can still be updated.

.PARAMETER CustomFieldName
Optional NinjaOne device Text field internal name. Submits the latest on-disk
verdict. Review the JSON result for installation and restart details.

.PARAMETER IgnorePendingReboot
Allow servicing when Windows already reports a pending restart.

.PARAMETER AllowReboot
Schedule a restart only after a successful servicing attempt that requires
one. Disabled by default. Available in install mode.

.PARAMETER RebootDelaySeconds
Delay for an allowed restart. Defaults to 120 seconds.

.PARAMETER Cu2016
Server 2016 and Windows 10 1607 cumulative update selection. Dec8 selects
KB5134786. Latest selects the December 10 out-of-band KB5143581.

.PARAMETER ResolveFromCatalog
Look up the pinned package in Microsoft Update Catalog first. By default the
script tries the pinned Microsoft download URL before the catalog.

.PARAMETER DownloadDir
Local, administrator-controlled package cache. Default is NemesIIS-Fix\Downloads
under native Program Files. Partial downloads are retained for retry.

.PARAMETER DownloadTimeoutMinutes
Download time budget per package location. Defaults to 120 minutes.

.PARAMETER InstallTimeoutMinutes
Time budget per installer invocation. Defaults to 120 minutes.

.PARAMETER KeepFiles
Keep verified .msu files after they have been accepted by Windows servicing.

.EXAMPLE
.\Install-NemesIisPatch.ps1 -AuditOnly

Audit only. Without -AuditOnly the script installs any missing update.

.EXAMPLE
.\Install-NemesIisPatch.ps1 -WhatIf

.EXAMPLE
.\Install-NemesIisPatch.ps1 -CustomFieldName nemesIisVerdict

.NOTES
Project: https://github.com/BlackArrowsDev/Security-Nemesiis-remediate
Baseline: https://github.com/offseq/nemesiis-check#fixed-builds
Exit 0 indicates a completed audit, preview, verified install, or a successful
install awaiting a restart. Exit 1 indicates a scan, verification, installation,
or publishing failure. Exit 2 indicates a prior pending restart blocked
servicing, 3 an unsupported install target, 4 insufficient space, 5 a download
failure, and 6 a concurrent installation job.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [switch] $Install,
    [switch] $AuditOnly,
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9_]*$')]
    [string] $CustomFieldName,
    [switch] $IgnorePendingReboot,
    [switch] $AllowReboot,
    [ValidateRange(60, 3600)]
    [int] $RebootDelaySeconds = 120,
    [ValidateSet('Dec8', 'Latest')]
    [string] $Cu2016 = 'Dec8',
    [switch] $ResolveFromCatalog,
    [ValidatePattern('^[A-Za-z]:[\\/]')]
    [string] $DownloadDir,
    [ValidateRange(1, 720)]
    [int] $DownloadTimeoutMinutes = 120,
    [ValidateRange(1, 720)]
    [int] $InstallTimeoutMinutes = 120,
    [switch] $KeepFiles
)

# 32-bit hosts see redirected registry keys and system folders: relaunch in native PowerShell.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
    $nativePowerShell = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $nativePowerShell) {
        $forward = foreach ($parameter in $PSBoundParameters.GetEnumerator()) {
            if ($parameter.Value -is [switch]) {
                '-{0}:${1}' -f $parameter.Key, ([bool] $parameter.Value).ToString().ToLowerInvariant()
            }
            else {
                "-{0} '{1}'" -f $parameter.Key, ("$($parameter.Value)" -replace "'", "''")
            }
        }
        $command = "& '{0}' {1}; exit `$LASTEXITCODE" -f ($PSCommandPath -replace "'", "''"), ($forward -join ' ')
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        & $nativePowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded
        exit $LASTEXITCODE
    }
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$successCodes = 0, 3010, 2359302

# Kept as one script body so it can be pasted into an RMM. The pinned x64
# package identities below are Microsoft Update Catalog SHA-1 identifiers.
$catalogBase = 'https://catalog.s.download.windowsupdate.com'
$packages = @{
    'KB5134638' = @{ Size = 13031905; Sha1 = '1c509c9ac726c349e6699e40467cd1f30cb6568d'
        Url = "$catalogBase/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu"
    }
    'KB5134786' = @{ Size = 1735622323; Sha1 = '1498fc079b1f3c70dc69653c435792a33b606c28'; TargetUbr = 9782
        Url = "$catalogBase/d/msdownload/update/software/secu/2026/12/windows10.0-kb5134786-x64_1498fc079b1f3c70dc69653c435792a33b606c28.msu"
    }
    'KB5143581' = @{ Size = 1735390582; Sha1 = 'a44a2f58c9a7b0d1d7a623987553c969d24fec47'; TargetUbr = 9784
        Url = "$catalogBase/d/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu"
    }
    'KB5137295' = @{ Size = 64113632; Sha1 = 'eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205'
        Url = "$catalogBase/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137295-x64-ndp48_eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205.msu"
    }
    'KB5137290' = @{ Size = 91738084; Sha1 = 'b2bf6dc14335be77b22e703848812954a6cdca6c'
        Url = "$catalogBase/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137290-x64_b2bf6dc14335be77b22e703848812954a6cdca6c.msu"; Aliases = @('KB5139772')
    }
    'KB5137289' = @{ Size = 96670925; Sha1 = '5d3b4f017d57280abb45c0854871a2cf447a75b4'
        Url = "$catalogBase/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137289-x64-ndp48_5d3b4f017d57280abb45c0854871a2cf447a75b4.msu"; Aliases = @('KB5139772')
    }
    'KB5137288' = @{ Size = 82544316; Sha1 = 'f5f423db3fcce3985ba509bb82f489bbfbcee03b'
        Url = "$catalogBase/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137288-x64-ndp48_f5f423db3fcce3985ba509bb82f489bbfbcee03b.msu"
    }
    'KB5137285' = @{ Size = 97766539; Sha1 = 'ec424eeaad54167700c09cf52e3b9eda1311eb41'
        Url = "$catalogBase/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137285-x64-ndp481_ec424eeaad54167700c09cf52e3b9eda1311eb41.msu"
    }
    # Win11 24H2/25H2 share one x64 package; the catalog serves it from delivery.mp.microsoft.com, not windowsupdate.com
    'KB5137282' = @{ Size = 97073543; Sha1 = 'bbcebf76a7279994641423104869a95bfff81be6'
        Url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/940be41d-b818-4d89-8567-4d27a94b54c4/public/windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu'
    }
}


function Get-NemesIisFixedVersion {
    param(
        [int] $WindowsBuild,
        [version] $FileVersion
    )

    # Rows follow the ASP.NET Framework servicing lines in the baseline reference.
    # A missing row or unrecognized file family requires review.
    $baseline = switch ($WindowsBuild) {
        14393 { @{ Clr2 = '2.0.50727.8990'; Legacy4 = '4.7.4152.0'; Net48 = '4.8.4813.0' } }
        17763 { @{ Clr2 = '2.0.50727.9077'; Legacy4 = '4.7.4152.0'; Net48 = '4.8.4813.0' } }
        { $_ -in 19044, 19045, 20348 } {
            @{ Clr2 = '2.0.50727.9192'; Net48 = '4.8.4813.0'; Net481 = '4.8.9366.0' }
        }
        # Windows 11 23H2 (22631) has no row: MSRC revision 2 (2026-12-09) withdrew its fix.
        { $_ -in 26100, 26200, 28000 } {
            @{ Clr2 = '2.0.50727.9192'; Net481 = '4.8.9366.0' }
        }
        26300 { @{ Clr2 = '2.0.50727.9192'; Net481 = '4.8.10011.0' } }
    }

    if (-not $baseline) {
        return
    }

    $family = switch ("$($FileVersion.Major).$($FileVersion.Minor)") {
        '2.0' { 'Clr2' }
        { $_ -in '4.6', '4.7' } { 'Legacy4' }
        '4.8' {
            if ($FileVersion.Build -lt 9000) {
                'Net48'
            }
            elseif ($FileVersion.Build -lt 10000 -or $WindowsBuild -eq 26300) {
                'Net481'
            }
        }
    }

    if ($family -and $baseline.ContainsKey($family)) {
        [version] $baseline[$family]
    }
}

function Get-SystemWebFile {
    param([string] $WindowsDirectory)

    foreach ($framework in 'Framework', 'Framework64') {
        foreach ($clr in 'v2.0.50727', 'v4.0.30319') {
            $relativePath = "Microsoft.NET\$framework\$clr\System.Web.dll"
            if (Test-Path -LiteralPath (Join-Path $WindowsDirectory $relativePath) -PathType Leaf) {
                $relativePath
            }
        }
    }

    foreach ($assemblyRoot in 'assembly', 'Microsoft.NET\assembly') {
        foreach ($cache in 'GAC', 'GAC_32', 'GAC_64', 'GAC_MSIL') {
            $relativeCache = "$assemblyRoot\$cache\System.Web"
            $cachePath = Join-Path $WindowsDirectory $relativeCache
            if (Test-Path -LiteralPath $cachePath -PathType Container) {
                foreach ($entry in Get-ChildItem -LiteralPath $cachePath -Directory) {
                    $relativePath = "$relativeCache\$($entry.Name)\System.Web.dll"
                    if (Test-Path -LiteralPath (Join-Path $WindowsDirectory $relativePath) -PathType Leaf) {
                        $relativePath
                    }
                }
            }
        }
    }
}

function Get-LoadedSystemWeb {
    # Running IIS workers keep the old System.Web mapped until the app pool recycles or the host restarts.
    param([string] $WindowsDirectory, [int] $WindowsBuild)

    $wowPowerShell = Join-Path $WindowsDirectory 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
    foreach ($process in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) {
        try {
            $files = @($process.Modules | ForEach-Object { $_.FileName })
            # A 64-bit process does not list the managed modules of a 32-bit worker: ask 32-bit PowerShell.
            if ($process.Path -like '*\SysWOW64\*' -and -not ($files -match '\\System\.Web(\.ni)?\.dll$')) {
                $files = @(& $wowPowerShell -NoProfile -NonInteractive -Command "(Get-Process -Id $($process.Id) -ErrorAction Stop).Modules.FileName")
            }
            # Without access the module list is empty rather than an error.
            if (-not $files) { throw 'The module list is empty.' }
            foreach ($file in @($files -match '\\System\.Web(\.ni)?\.dll$')) {
                $info = (Get-Item -LiteralPath $file).VersionInfo
                $version = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
                $minimum = Get-NemesIisFixedVersion -WindowsBuild $WindowsBuild -FileVersion $version
                [pscustomobject] [ordered] @{
                    Pid = $process.Id
                    Path = $file
                    Version = $version.ToString()
                    FixedVersion = if ($minimum) { $minimum.ToString() } else { $null }
                    Status = if (-not $minimum) { 'ReviewBaseline' } elseif ($version -lt $minimum) { 'BelowFixedBuild' } else { 'MeetsFixedBuild' }
                }
            }
        }
        catch {
            Write-Verbose "Could not read the modules of w3wp $($process.Id). $($_.Exception.Message)"
            [pscustomobject] [ordered] @{ Pid = $process.Id; Path = $null; Version = $null; FixedVersion = $null; Status = 'Unreadable' }
        }
    }
}

function Test-StaleWorker {
    param([object[]] $LoadedSystemWeb)
    @($LoadedSystemWeb | Where-Object { $_ -and $_.Status -eq 'BelowFixedBuild' }).Count -gt 0
}

function Get-NemesIisVerdict {
    param(
        [object[]] $SystemWeb,
        [bool] $RestartPending,
        [object[]] $LoadedSystemWeb
    )

    $statuses = @($SystemWeb | ForEach-Object { $_.Status })
    if ($statuses -contains 'BelowFixedBuild') {
        return 'BELOW_FIXED_BUILD'
    }
    if ($statuses.Count -eq 0 -or $statuses -contains 'Unreadable') {
        return 'UNKNOWN'
    }
    if ($statuses -contains 'ReviewBaseline') {
        return 'REVIEW_BASELINE'
    }
    # Patched on disk, but a restart is pending or a running worker still has an old System.Web loaded.
    if ($RestartPending -or (Test-StaleWorker $LoadedSystemWeb)) {
        return 'RESTART_PENDING'
    }
    'PATCHED_ON_DISK'
}

function Publish-NemesIisVerdict {
    param(
        [string] $Name,
        [string] $Verdict
    )

    if (Get-Command -Name Set-NinjaProperty -ErrorAction SilentlyContinue) {
        $null = Set-NinjaProperty -Name $Name -Type Text -Value $Verdict -ErrorAction Stop -Confirm:$false
    }
    elseif (Get-Command -Name Ninja-Property-Set -ErrorAction SilentlyContinue) {
        $null = Ninja-Property-Set -Name $Name -Value $Verdict
    }
    else {
        throw 'The NinjaOne custom field commands are unavailable.'
    }
}

function Get-NemesIisEvidence {
    param([string] $WindowsDirectory, [int] $WindowsBuild)

    foreach ($relativePath in Get-SystemWebFile -WindowsDirectory $WindowsDirectory) {
        $location = Join-Path $WindowsDirectory $relativePath
        $evidence = [ordered] @{
            Location = $relativePath
            Version = $null
            FixedVersion = $null
            Status = 'Unreadable'
        }
        try {
            $info = (Get-Item -LiteralPath $location).VersionInfo
            $version = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
            if ($version.Major -eq 0) {
                throw 'The assembly has no usable file version.'
            }

            $evidence.Version = $version.ToString()
            $minimum = Get-NemesIisFixedVersion -WindowsBuild $WindowsBuild -FileVersion $version
            $evidence.Status = 'ReviewBaseline'
            if ($minimum) {
                $evidence.FixedVersion = $minimum.ToString()
                $evidence.Status = if ($version -lt $minimum) { 'BelowFixedBuild' } else { 'MeetsFixedBuild' }
            }
        }
        catch {
            Write-Verbose "Could not read $relativePath. $($_.Exception.Message)"
        }
        Write-Verbose "$relativePath has status $($evidence.Status)."
        [pscustomobject] $evidence
    }
}

function Get-ServicingRestartFlag {
    foreach ($key in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )) {
        if (Test-Path -LiteralPath $key) {
            Write-Verbose "Pending servicing registry key $key."
            $key.Substring($key.LastIndexOf('\') + 1)
        }
    }
}

function Get-NemesIisPackagePlan {
    param(
        [int] $WindowsBuild,
        [int] $Ubr,
        [int] $NetRelease,
        [object[]] $BelowBaseline,
        [string] $Server2016Update
    )

    switch ($WindowsBuild) {
        14393 {
            $needsLegacy = @($BelowBaseline | Where-Object Version -Match '^(2\.|4\.[67]\.)').Count -gt 0
            $needsNet48 = @($BelowBaseline | Where-Object Version -Match '^4\.8\.').Count -gt 0
            $cu = if ($Server2016Update -eq 'Latest') { 'KB5143581' } else { 'KB5134786' }

            # A superseding OS CU also fixes the legacy branches. Skip its SSU
            # when the requested CU is already covered by the OS revision.
            $needsCu = $needsLegacy -and $Ubr -lt $packages[$cu].TargetUbr
            if ($needsCu) { 'KB5134638' }
            if ($needsNet48) { 'KB5137295' }
            if ($needsCu) { $cu }
        }
        17763 {
            if ($NetRelease -ge 528040) { 'KB5137289' } else { 'KB5137290' }
        }
        19045 {
            if ($NetRelease -ge 533320) { 'KB5137285' } else { 'KB5137288' }
        }
        { $_ -in 26100, 26200 } { 'KB5137282' }
    }
}

function Get-InstalledKb {
    try {
        Get-HotFix | ForEach-Object { $_.HotFixID }
    }
    catch {
        Write-Verbose "Get-HotFix inventory unavailable. $($_.Exception.Message)"
    }
    try {
        foreach ($package in Get-WindowsPackage -Online) {
            if ($package.PackageState -eq 'Installed' -and $package.PackageName -match '\b(KB\d+)\b') {
                $Matches[1]
            }
        }
    }
    catch {
        Write-Verbose "DISM package inventory unavailable. $($_.Exception.Message)"
    }
}

function Find-PinnedCatalogUrl {
    param([string] $Kb, [hashtable] $Package)

    $catalog = 'https://www.catalog.update.microsoft.com'
    $page = Invoke-WebRequest -UseBasicParsing -Uri "$catalog/Search.aspx?q=$Kb" -TimeoutSec 30 -MaximumRedirection 0
    $ids = [regex]::Matches($page.Content, '<tr\s+id="([a-f0-9-]{36})_R\d+"', 'IgnoreCase')
    $hash = [regex]::Escape($Package.Sha1)
    $filePattern = "https://[a-z0-9.]+/[^'""\s<>]*_${hash}\.msu"
    foreach ($id in $ids) {
        $guid = $id.Groups[1].Value
        $body = @{ updateIDs = '[{"size":0,"languages":"","uidInfo":"__ID__","updateID":"__ID__"}]'.Replace('__ID__', $guid) }
        $dialog = Invoke-WebRequest -UseBasicParsing -Uri "$catalog/DownloadDialog.aspx" -Method Post -Body $body -TimeoutSec 30 -MaximumRedirection 0
        foreach ($link in [regex]::Matches($dialog.Content, $filePattern, 'IgnoreCase')) {
            $uri = [uri] $link.Value
            if ($uri.Host -match '(^|\.)download\.windowsupdate\.com$|(^|\.)delivery\.mp\.microsoft\.com$') {
                return $uri.AbsoluteUri
            }
        }
    }
    throw "The Microsoft Update Catalog did not return the pinned x64 payload for $Kb."
}

function Save-NemesIisDownload {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingBrokenHashAlgorithms', '', Justification = 'SHA-1 is the pinned Microsoft Catalog identifier for these files. Windows servicing checks the Microsoft package signature.')]
    param(
        [string] $Uri,
        [string] $Path,
        [long] $Size,
        [string] $Sha1,
        [int] $TimeoutMinutes
    )

    $timer = [Diagnostics.Stopwatch]::StartNew()
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $output = $null
        $inputStream = $null
        $response = $null
        try {
            $offset = if ([IO.File]::Exists($Path)) { (Get-Item -LiteralPath $Path).Length } else { 0L }
            if ($offset -eq $Size -and (Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash -eq $Sha1) {
                return
            }
            if ($offset -ge $Size) {
                Remove-Item -LiteralPath $Path -Force -Confirm:$false
                $offset = 0L
            }

            $remaining = [int] [math]::Min(60000, ($TimeoutMinutes * 60000) - $timer.ElapsedMilliseconds)
            if ($remaining -le 0) { throw 'Download time budget elapsed.' }

            Write-Verbose "Download attempt $attempt for $Uri, starting at byte $offset."
            $request = [Net.HttpWebRequest]::Create($Uri)
            $request.AllowAutoRedirect = $false
            $request.Timeout = $remaining
            $request.ReadWriteTimeout = $remaining
            $request.UserAgent = 'Install-NemesIisPatch'
            $request.Proxy = [Net.WebRequest]::GetSystemWebProxy()
            if ($request.Proxy) { $request.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials }
            if ($offset -gt 0) { $request.AddRange([long] $offset) }
            $response = $request.GetResponse()

            $mode = [IO.FileMode]::Create
            if ([int] $response.StatusCode -eq 206 -and $offset -gt 0) {
                if ($response.Headers['Content-Range'] -ne "bytes $offset-$($Size - 1)/$Size") {
                    throw 'The server returned an unexpected byte range.'
                }
                $mode = [IO.FileMode]::Append
            }
            elseif ([int] $response.StatusCode -ne 200) {
                throw "Unexpected download HTTP status $([int] $response.StatusCode)."
            }

            $inputStream = $response.GetResponseStream()
            $output = [IO.File]::Open($Path, $mode, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $buffer = [byte[]]::new(1MB)
            $lastReport = $timer.ElapsedMilliseconds
            while (($count = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                if ($timer.Elapsed.TotalMinutes -ge $TimeoutMinutes -or $output.Length + $count -gt $Size) {
                    throw 'Download exceeded the time budget or pinned file size.'
                }
                $output.Write($buffer, 0, $count)
                if ($timer.ElapsedMilliseconds - $lastReport -ge 30000) {
                    Write-Information -InformationAction Continue ('[INFO] Downloaded {0:N0} of {1:N0} MB.' -f ($output.Length / 1MB), ($Size / 1MB))
                    $lastReport = $timer.ElapsedMilliseconds
                }
            }
            $output.Dispose()
            $output = $null
            if ((Get-Item -LiteralPath $Path).Length -ne $Size) {
                throw 'Download ended before reaching the pinned file size.'
            }
            if ((Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash -ne $Sha1) {
                Remove-Item -LiteralPath $Path -Force -Confirm:$false
                throw 'The downloaded file hash did not match the pinned Microsoft package.'
            }
            return
        }
        catch {
            if ($attempt -eq 3 -or $timer.Elapsed.TotalMinutes -ge $TimeoutMinutes) { throw }
            Write-Verbose "The download will be retried. $($_.Exception.Message)"
        }
        finally {
            if ($output) { $output.Dispose() }
            if ($inputStream) { $inputStream.Dispose() }
            if ($response) { $response.Dispose() }
        }
    }
}

function Invoke-WindowsServicing {
    param([string] $Executable, [string] $Arguments, [int] $TimeoutMinutes)

    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -WindowStyle Hidden -PassThru
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (-not $process.WaitForExit(15000)) {
            if ($timer.Elapsed.TotalMinutes -ge $TimeoutMinutes) {
                if (-not $process.HasExited) { $process.Kill() }
                throw "$(Split-Path -Leaf $Executable) timed out after $TimeoutMinutes minutes."
            }
            Write-Information -InformationAction Continue "[INFO] $(Split-Path -Leaf $Executable) is still running after $([int] $timer.Elapsed.TotalSeconds) seconds."
        }
        $process.ExitCode
    }
    finally {
        $process.Dispose()
    }
}

function Install-NemesIisPackage {
    param(
        [string] $Kb,
        [string] $Path,
        [string] $WindowsDirectory,
        [int] $WindowsBuild,
        [int] $TimeoutMinutes
    )

    $system32 = Join-Path $WindowsDirectory 'System32'
    $method = 'WUSA'
    Write-Information -InformationAction Continue "[INFO] Installing $Kb with WUSA."
    $code = Invoke-WindowsServicing (Join-Path $system32 'wusa.exe') ('"{0}" /quiet /norestart' -f $Path) $TimeoutMinutes
    Write-Verbose "WUSA returned $code for $Kb."
    if ($code -notin $successCodes) {
        if ($code.ToString('X8') -eq '80240017') {
            return [pscustomobject] @{ Kb = $Kb; Method = $method; ExitCode = $code }
        }
        Write-Warning "[WARN] WUSA returned $code for $Kb. Trying DISM."
        $method = 'DISM'
        $dism = Join-Path $system32 'dism.exe'
        $packagePath = $Path
        $extractionPath = $null
        try {
            if ($WindowsBuild -lt 22000) {
                # Older Windows versions require a CAB for online DISM use.
                $extractionPath = Join-Path (Split-Path -Parent $Path) ([guid]::NewGuid().ToString())
                $null = New-Item -Path $extractionPath -ItemType Directory -Confirm:$false
                $expandArgs = '-F:*.cab "{0}" "{1}"' -f $Path, $extractionPath
                $expandCode = Invoke-WindowsServicing (Join-Path $system32 'expand.exe') $expandArgs $TimeoutMinutes
                if ($expandCode -ne 0) { throw "Could not extract the $Kb package. expand.exe returned $expandCode." }
                $cabs = @(Get-ChildItem -LiteralPath $extractionPath -File -Filter "*$Kb*.cab")
                if ($cabs.Count -ne 1) { throw "Expected one servicing CAB for $Kb and found $($cabs.Count)." }
                $packagePath = $cabs[0].FullName
            }

            $dismArgs = '/Online /Add-Package /PackagePath:"{0}" /NoRestart /Quiet' -f $packagePath
            $code = Invoke-WindowsServicing $dism $dismArgs $TimeoutMinutes
        }
        finally {
            if ($extractionPath -and (Test-Path -LiteralPath $extractionPath)) {
                Remove-Item -LiteralPath $extractionPath -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
    }
    [pscustomobject] @{ Kb = $Kb; Method = $method; ExitCode = $code }
}

function Invoke-NemesIisPatch {
    param(
        [System.Collections.Specialized.OrderedDictionary] $Summary,
        [string] $WindowsDirectory,
        [string] $CacheDirectory,
        [switch] $ResolveFromCatalog,
        [int] $DownloadTimeoutMinutes,
        [int] $InstallTimeoutMinutes,
        [switch] $KeepFiles
    )

    $Summary.Result = 'INSTALL_ERROR'
    $null = New-Item -Path $CacheDirectory -ItemType Directory -Force -Confirm:$false
    foreach ($kb in $Summary.Planned) {
        $package = $packages[$kb]
        $path = Join-Path $CacheDirectory "$kb-$($package.Sha1).msu"
        Write-Information -InformationAction Continue "[INFO] Downloading $kb from Microsoft."
        $download = @{
            Path = $path
            Size = $package.Size
            Sha1 = $package.Sha1
            TimeoutMinutes = $DownloadTimeoutMinutes
        }
        try {
            if ($ResolveFromCatalog) {
                $url = Find-PinnedCatalogUrl -Kb $kb -Package $package
                Save-NemesIisDownload @download -Uri $url
            }
            else {
                try {
                    Save-NemesIisDownload @download -Uri $package.Url
                }
                catch {
                    Write-Warning "[WARN] The pinned URL failed for $kb. Looking up the same package in Microsoft Update Catalog."
                    Write-Verbose $_.Exception.Message
                    $url = Find-PinnedCatalogUrl -Kb $kb -Package $package
                    Save-NemesIisDownload @download -Uri $url
                }
            }
        }
        catch {
            $Summary.Result = 'DOWNLOAD_FAILED'
            $Summary.ExitCode = 5
            throw
        }

        # Keep the mutex while servicing, verification and field publishing run.
        $Summary.ServicingAttempted = $true
        $receipt = Install-NemesIisPackage -Kb $kb -Path $path -WindowsDirectory $WindowsDirectory -WindowsBuild $Summary.WindowsBuild -TimeoutMinutes $InstallTimeoutMinutes
        if ($receipt.ExitCode.ToString('X8') -eq '80240017') {
            # WU_E_NOT_APPLICABLE: Windows declined the package for this device. Record it and move on;
            # the post-install scan decides whether the files now meet the baseline.
            Write-Warning "[WARN] Windows reports $kb is not applicable to this device. Skipping it."
            $Summary.NotApplicable += $kb
            if (-not $KeepFiles) {
                Remove-Item -LiteralPath $path -Force -Confirm:$false -ErrorAction SilentlyContinue
            }
            continue
        }
        $Summary.Installed += $receipt
        if ($receipt.ExitCode -notin $successCodes) {
            $Summary.Result = 'INSTALL_FAILED'
            throw "$($receipt.Method) returned $($receipt.ExitCode) for $kb."
        }
        $Summary.RebootRequired = $Summary.RebootRequired -or $receipt.ExitCode -eq 3010
        if (-not $KeepFiles) {
            Remove-Item -LiteralPath $path -Force -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
    if ($Summary.Installed.Count -eq 0) {
        # Every planned package was declined as not applicable, so nothing changed on disk.
        $Summary.Result = 'NO_APPLICABLE_PACKAGE'
        $Summary.ExitCode = 1
        Write-Warning '[WARN] Windows declined every planned package as not applicable. Review the file evidence and servicing state.'
        return
    }
    $Summary.Result = 'SERVICING_COMPLETE'
}

function Test-NativeX64Process {
    [Environment]::Is64BitProcess -and
        $env:PROCESSOR_ARCHITECTURE -eq 'AMD64' -and
        $env:PROCESSOR_ARCHITEW6432 -ne 'ARM64'
}

# Keep honoring an explicit -Install:$false from existing jobs.
$installRequested = -not $AuditOnly -and ($Install -or -not $PSBoundParameters.ContainsKey('Install'))
$summary = [ordered] @{
    Script = 'Install-NemesIisPatch'
    ComputerName = [Environment]::MachineName
    TimestampUtc = [DateTime]::UtcNow.ToString('o')
    Cve = 'CVE-2026-142748'
    BaselineDate = '2026-12-08'
    InstallRequested = $installRequested
    WhatIf = [bool] $WhatIfPreference
    Result = 'UNKNOWN'
    Verdict = 'UNKNOWN'
    VerdictBefore = 'UNKNOWN'
    IisInstalled = $null
    WindowsBuild = $null
    Ubr = $null
    NetRelease = $null
    RestartFlagsBefore = @()
    RestartFlagsAfter = @()
    SystemWebBefore = @()
    SystemWebAfter = @()
    LoadedSystemWebBefore = @()
    LoadedSystemWebAfter = @()
    Planned = @()
    Skipped = @()
    NotApplicable = @()
    Installed = @()
    ServicingAttempted = $false
    RebootRequired = $false
    RebootScheduled = $false
    CustomFieldWrite = 'NotRequested'
    Error = $null
    ExitCode = 0
}

$mode = if (-not $installRequested) { 'Audit only' } elseif ($WhatIfPreference) { 'Install preview' } else { 'Check and install' }
Write-Information -InformationAction Continue "[INFO] $mode on $($summary.ComputerName)."
$mutex = $null
$lockAcquired = $false
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $summary.Result = 'UNSUPPORTED_OS'
        $summary.ExitCode = 3
        throw 'This workflow requires Windows.'
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $summary.Result = 'UNSUPPORTED_ARCHITECTURE'
        $summary.ExitCode = 3
        throw 'Use native 64-bit Windows PowerShell to read the correct registry and directories.'
    }
    if ($AllowReboot -and -not $installRequested) {
        throw '-AllowReboot requires install mode.'
    }

    $summary.IisInstalled = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
    if (-not $summary.IisInstalled) {
        $summary.Verdict = 'NO_IIS'
        $summary.VerdictBefore = $summary.Verdict
        $summary.Result = 'NO_IIS'
    }
    else {
        if ($installRequested -and -not $WhatIfPreference) {
            $created = $false
            # Machine-wide lock so two installation jobs cannot run together.
            $mutex = [Threading.Mutex]::new($true, 'Global\NemesIIS-Remediate-Install', [ref] $created)
            $lockAcquired = $created
            if (-not $lockAcquired) {
                $summary.Result = 'ALREADY_RUNNING'
                $summary.ExitCode = 6
                throw 'Another NemesIIS installation job is running.'
            }
        }

        $windowsDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
        if (-not $windowsDirectory) { throw 'The Windows directory is unavailable.' }
        $windowsKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $summary.WindowsBuild = [int] (Get-ItemPropertyValue -LiteralPath $windowsKey -Name CurrentBuildNumber)
        if ($summary.WindowsBuild -le 0) { throw 'The Windows build number is unavailable.' }
        $summary.RestartFlagsBefore = @(Get-ServicingRestartFlag)
        $summary.SystemWebBefore = @(Get-NemesIisEvidence -WindowsDirectory $windowsDirectory -WindowsBuild $summary.WindowsBuild)
        $summary.LoadedSystemWebBefore = @(Get-LoadedSystemWeb -WindowsDirectory $windowsDirectory -WindowsBuild $summary.WindowsBuild)
        $summary.Verdict = Get-NemesIisVerdict -SystemWeb $summary.SystemWebBefore -RestartPending ($summary.RestartFlagsBefore.Count -gt 0) -LoadedSystemWeb $summary.LoadedSystemWebBefore
        $summary.VerdictBefore = $summary.Verdict
        # Stale workers only count once the files on disk are fixed, so they never block an install.
        $summary.RebootRequired = $summary.RestartFlagsBefore.Count -gt 0 -or $summary.Verdict -eq 'RESTART_PENDING'
        Write-Information -InformationAction Continue "[INFO] Windows build $($summary.WindowsBuild), $($summary.SystemWebBefore.Count) System.Web copies checked, verdict $($summary.Verdict)."

        switch ($summary.Verdict) {
            'UNKNOWN' {
                $summary.Result = 'SCAN_FAILED'
                $summary.ExitCode = 1
            }
            'BELOW_FIXED_BUILD' {
                $summary.Result = 'AUDIT_COMPLETE'
                if ($installRequested) {
                    if (-not (Test-NativeX64Process)) {
                        $summary.Result = 'UNSUPPORTED_ARCHITECTURE'
                        $summary.ExitCode = 3
                    }
                    elseif ($summary.WindowsBuild -notin 14393, 17763, 19045, 26100, 26200) {
                        $summary.Result = 'UNSUPPORTED_OS'
                        $summary.ExitCode = 3
                    }
                    elseif ($summary.RebootRequired -and -not $IgnorePendingReboot) {
                        $summary.Result = 'SKIPPED_REBOOT_PENDING'
                        $summary.ExitCode = 2
                        Write-Warning '[WARN] Windows servicing already requires a restart. Restart the device and rerun, or explicitly use -IgnorePendingReboot.'
                    }
                    else {
                        $summary.Ubr = [int] (Get-ItemPropertyValue -LiteralPath $windowsKey -Name UBR -ErrorAction SilentlyContinue)
                        $netKey = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
                        $summary.NetRelease = [int] (Get-ItemPropertyValue -LiteralPath $netKey -Name Release -ErrorAction SilentlyContinue)
                        $belowBaseline = @($summary.SystemWebBefore | Where-Object Status -EQ 'BelowFixedBuild')
                        $wanted = @(Get-NemesIisPackagePlan -WindowsBuild $summary.WindowsBuild -Ubr $summary.Ubr -NetRelease $summary.NetRelease -BelowBaseline $belowBaseline -Server2016Update $Cu2016)
                        $installed = if ($wanted.Count) { @(Get-InstalledKb) }
                        foreach ($kb in $wanted) {
                            $package = $packages[$kb]
                            $aliasInstalled = $package.ContainsKey('Aliases') -and @($package.Aliases | Where-Object { $_ -in $installed }).Count -gt 0
                            if ($kb -in $installed -or $aliasInstalled) {
                                $summary.Skipped += $kb
                            }
                            else {
                                $summary.Planned += $kb
                            }
                        }

                        if ($summary.Planned.Count -eq 0) {
                            $summary.Result = 'NO_APPLICABLE_PACKAGE'
                            $summary.ExitCode = 1
                            Write-Warning '[WARN] The files are still below baseline, and the mapped updates are already covered. Review the file evidence and servicing state.'
                        }
                        else {
                            $plan = $summary.Planned -join ', '
                            Write-Information -InformationAction Continue "[INFO] Update plan for this device is $plan."
                            if ($PSCmdlet.ShouldProcess($summary.ComputerName, "Download and install $plan")) {
                                $cache = if ($DownloadDir) { $DownloadDir } else {
                                    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'NemesIIS-Fix\Downloads'
                                }
                                $cacheDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($cache))
                                $systemDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($windowsDirectory))
                                $largest = ($summary.Planned | ForEach-Object { $packages[$_].Size } | Measure-Object -Maximum).Maximum
                                # Room for the download, any extracted CAB and servicing scratch space.
                                if ($cacheDrive.AvailableFreeSpace -lt (2 * $largest + 2GB) -or $systemDrive.AvailableFreeSpace -lt ($largest + 2GB)) {
                                    $summary.Result = 'INSUFFICIENT_DISK_SPACE'
                                    $summary.ExitCode = 4
                                    throw 'Free space is insufficient for the update and Windows servicing on the cache or system drive.'
                                }
                                $patch = @{
                                    Summary = $summary
                                    WindowsDirectory = $windowsDirectory
                                    CacheDirectory = $cache
                                    ResolveFromCatalog = $ResolveFromCatalog
                                    DownloadTimeoutMinutes = $DownloadTimeoutMinutes
                                    InstallTimeoutMinutes = $InstallTimeoutMinutes
                                    KeepFiles = $KeepFiles
                                }
                                $originalProtocols = [Net.ServicePointManager]::SecurityProtocol
                                try {
                                    # Legacy Windows PowerShell can default to a pre-TLS 1.2 protocol list.
                                    if ($originalProtocols -ne 0) {
                                        [Net.ServicePointManager]::SecurityProtocol = $originalProtocols -bor [Net.SecurityProtocolType]::Tls12
                                    }
                                    Invoke-NemesIisPatch @patch
                                }
                                finally {
                                    [Net.ServicePointManager]::SecurityProtocol = $originalProtocols
                                }
                            }
                            else {
                                $summary.Result = if ($WhatIfPreference) { 'WHATIF' } else { 'DECLINED' }
                            }
                        }
                    }
                }
            }
            'PATCHED_ON_DISK' { $summary.Result = 'ALREADY_FIXED' }
            default { $summary.Result = $summary.Verdict }
        }
    }
}
catch {
    if ($summary.ExitCode -eq 0) { $summary.ExitCode = 1 }
    if ($summary.Result -in 'UNKNOWN', 'AUDIT_COMPLETE') { $summary.Result = 'ERROR' }
    $summary.Error = $_.Exception.Message
    Write-Warning "[WARN] $($summary.Error)"
}
finally {
    try {
        if ($summary.ServicingAttempted) {
            Write-Information -InformationAction Continue '[INFO] Rechecking System.Web and Windows servicing restart flags.'
            $summary.Verdict = 'UNKNOWN'
            try {
                $summary.RestartFlagsAfter = @(Get-ServicingRestartFlag)
                $summary.SystemWebAfter = @(Get-NemesIisEvidence -WindowsDirectory $windowsDirectory -WindowsBuild $summary.WindowsBuild)
                $summary.LoadedSystemWebAfter = @(Get-LoadedSystemWeb -WindowsDirectory $windowsDirectory -WindowsBuild $summary.WindowsBuild)
                $summary.RebootRequired = ($summary.RestartFlagsAfter.Count -gt 0) -or
                    @($summary.Installed | Where-Object ExitCode -EQ 3010).Count -gt 0 -or
                    (Test-StaleWorker $summary.LoadedSystemWebAfter)
                $summary.Verdict = Get-NemesIisVerdict -SystemWeb $summary.SystemWebAfter -RestartPending $summary.RebootRequired -LoadedSystemWeb $summary.LoadedSystemWebAfter
            }
            catch {
                Write-Warning "[WARN] Post-install scan failed. $($_.Exception.Message)"
            }
            if ($summary.Result -eq 'SERVICING_COMPLETE') {
                switch ($summary.Verdict) {
                    'PATCHED_ON_DISK' { $summary.Result = 'FIXED' }
                    'RESTART_PENDING' { $summary.Result = 'INSTALLED_REBOOT_REQUIRED' }
                    'BELOW_FIXED_BUILD' {
                        if ($summary.RebootRequired) { $summary.Result = 'INSTALLED_REBOOT_REQUIRED' }
                        else { $summary.Result = 'VERIFICATION_FAILED' }
                    }
                    default { $summary.Result = 'VERIFICATION_FAILED' }
                }
                if ($summary.Result -eq 'VERIFICATION_FAILED') {
                    $summary.ExitCode = 1
                }
            }
        }

        if ($CustomFieldName -and $null -ne $summary.IisInstalled -and $summary.Result -ne 'ALREADY_RUNNING') {
            $summary.CustomFieldWrite = 'Skipped'
            if ($PSCmdlet.ShouldProcess($CustomFieldName, "Publish NemesIIS verdict $($summary.Verdict)")) {
                try {
                    Publish-NemesIisVerdict -Name $CustomFieldName -Verdict $summary.Verdict
                    $summary.CustomFieldWrite = 'Submitted'
                }
                catch {
                    $summary.CustomFieldWrite = 'Failed'
                    if ($summary.ExitCode -eq 0) { $summary.ExitCode = 1 }
                    Write-Warning "[WARN] NinjaOne field update failed. $($_.Exception.Message)"
                }
            }
        }

        if ($AllowReboot -and $summary.Result -eq 'INSTALLED_REBOOT_REQUIRED' -and
            $PSCmdlet.ShouldProcess($summary.ComputerName, "Schedule a restart in $RebootDelaySeconds seconds")) {
            try {
                $shutdown = Join-Path $windowsDirectory 'System32\shutdown.exe'
                $null = & $shutdown /r /t $RebootDelaySeconds /d p:2:17 /c 'NemesIIS patch installation'
                if ($LASTEXITCODE -ne 0) { throw "shutdown.exe returned $LASTEXITCODE." }
                $summary.RebootScheduled = $true
            }
            catch {
                if ($summary.ExitCode -eq 0) { $summary.ExitCode = 1 }
                Write-Warning "[WARN] Could not schedule restart. $($_.Exception.Message)"
            }
        }
    }
    finally {
        if ($lockAcquired) { $mutex.ReleaseMutex() }
        if ($mutex) { $mutex.Dispose() }
    }
}

Write-Information -InformationAction Continue "[INFO] Result $($summary.Result), verdict $($summary.Verdict), restart required $($summary.RebootRequired), exit $($summary.ExitCode)."
[pscustomobject] $summary | ConvertTo-Json -Depth 6 -Compress
exit $summary.ExitCode
