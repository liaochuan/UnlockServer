[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceDir,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'UnlockServer'),
    [switch]$PreserveExistingConfig
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Trusted local installer for UnlockServer.
# - Requires an elevated administrator session before any write.
# - Only installs the explicit runtime allowlist from a verified source directory
#   (D1 portable layout: root-level files + optional SHA256SUMS.txt).
# - Never copies unlockserver.ini / devices.json / logs / credentials; existing
#   config/device/key/log files are preserved and only have their ACLs tightened.
# - Sets InstallDir to a protected DACL: SYSTEM/Administrators FullControl,
#   Users ReadAndExecute (no normal-user write).
# - Exit codes: 0 = success; 1 = validation/install failure.
# Output only contains paths/status, never config, device, log or secret contents.

$AllowlistFiles = @(
    'UnlockServer.exe',
    'UnlockServer.exe.config',
    'UnlockServer.Provider.dll',
    'InTheHand.Net.Bluetooth.dll',
    'Interop.TaskScheduler.dll',
    'System.Runtime.WindowsRuntime.dll',
    'Windows.winmd'
)
$ReadmeName = '使用说明.txt'
$ManifestName = 'SHA256SUMS.txt'
$AllowedSourceFiles = @($AllowlistFiles + $ReadmeName + $ManifestName)

$SystemSid = 'S-1-5-18'
$AdminsSid = 'S-1-5-32-544'
$UsersSid = 'S-1-5-32-545'
$TrustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$FullControlMask = [int64][System.Security.AccessControl.FileSystemRights]::FullControl

# Individual write/create/append/delete/change-permission/take-ownership bits.
$DangerousMask = [int64]0x00000002 -bor [int64]0x00000004 -bor [int64]0x00000010 -bor [int64]0x00000040 -bor
    [int64]0x00000100 -bor [int64]0x00010000 -bor [int64]0x00040000 -bor [int64]0x00080000 -bor
    [int64]0x10000000 -bor [int64]0x40000000

# Shared system directories under trusted roots must never be used as InstallDir.
$ProgramFilesSharedDirs = @(
    'common files', 'windowsapps', 'windows defender', 'windows mail', 'windows nt',
    'windows photo viewer', 'windows sidebar', 'internet explorer'
)
$WindowsSharedDirs = @(
    'system32', 'syswow64', 'winsxs', 'sysnative', 'temp', 'tasks', 'boot', 'fonts', 'inf',
    'assembly', 'servicing', 'softwaredistribution', 'prefetch', 'csc', 'help', 'ime', 'media',
    'microsoft.net', 'minidump', 'modifiablewindowsapps', 'ocr', 'panther', 'performance',
    'policydefinitions', 'registration', 'remotepackages', 'resources', 'schcache', 'security',
    'serviceprofiles', 'shellnew', 'speech', 'speech_onecore', 'systemapps', 'systemresources',
    'tracing', 'twain_32', 'usb monitor', 'vss', 'web'
)

function Install-NormalizePath {
    param([string]$Path, [string]$Label = 'path')
    if ([string]::IsNullOrWhiteSpace($Path)) { throw "$Label is empty." }
    if ($Path.IndexOf([char]0) -ge 0) { throw "$Label contains a NUL character." }
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.Length -lt 3 -or -not [char]::IsLetter($full[0]) -or $full[1] -ne ':' -or $full[2] -ne '\') {
        throw "$Label must be an absolute local drive path: $Path"
    }
    $trimmed = if ($full.Length -gt 3) { $full.TrimEnd('\') } else { $full }
    if ($trimmed.IndexOf(':', 2) -ge 0) { throw "$Label contains an alternate data stream or invalid colon: $Path" }
    if ($trimmed.Length -gt 3) {
        foreach ($part in $trimmed.Substring(3).Split('\')) {
            if ($part -eq '.' -or $part -eq '..' -or $part.EndsWith('.') -or $part.EndsWith(' ')) {
                throw "$Label contains an unsafe path segment: $Path"
            }
        }
    }
    return $trimmed
}

function Install-GetSha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Install-TestSameOrUnder {
    param([string]$Path, [string]$Root)
    if ([string]::IsNullOrEmpty($Path) -or [string]::IsNullOrEmpty($Root)) { return $false }
    if ([string]::Equals($Path, $Root, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $Path.StartsWith($Root + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

function Install-GetTrustedRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:WINDIR, $env:SystemRoot)) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        try {
            $root = Install-NormalizePath -Path $candidate -Label 'trusted root'
            if ($root.Length -ge 3) { $roots.Add($root) }
        } catch { }
    }
    return @($roots | Sort-Object -Unique | Sort-Object Length -Descending)
}

function Install-GetTrustedRootForPath {
    param([string]$FullPath)
    foreach ($root in (Install-GetTrustedRoots)) {
        if (Install-TestSameOrUnder -Path $FullPath -Root $root) { return $root }
    }
    return $null
}

function Install-GetRootBoundaryProblem {
    param([string]$FullPath, [string]$TrustedRoot)
    if ([string]::Equals($FullPath, $TrustedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        return "must be a dedicated subdirectory under a trusted root, not the trusted root itself: $FullPath"
    }
    if (-not $FullPath.StartsWith($TrustedRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return "not strictly under trusted root ${TrustedRoot}: $FullPath"
    }
    $relative = $FullPath.Substring($TrustedRoot.Length + 1)
    $firstSegment = $relative.Split('\')[0].ToLowerInvariant()
    $windowsRoots = @()
    foreach ($candidate in @($env:WINDIR, $env:SystemRoot)) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        try { $windowsRoots += (Install-NormalizePath -Path $candidate -Label 'Windows root') } catch { }
    }
    $isWindowsRoot = $false
    foreach ($root in $windowsRoots) {
        if ([string]::Equals($TrustedRoot, $root, [System.StringComparison]::OrdinalIgnoreCase)) { $isWindowsRoot = $true }
    }
    if ($isWindowsRoot) {
        if ($WindowsSharedDirs -contains $firstSegment) {
            return "must not be a shared Windows system directory: $FullPath"
        }
    } else {
        if ($ProgramFilesSharedDirs -contains $firstSegment) {
            return "must not be a shared Program Files system directory: $FullPath"
        }
    }
    return $null
}

function Install-GetPathComponents {
    param([string]$FullPath)
    $root = $FullPath.Substring(0, 3)
    $components = New-Object System.Collections.Generic.List[string]
    $components.Add($root)
    $current = $root
    foreach ($part in $FullPath.Substring(3).Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries)) {
        $current = [System.IO.Path]::Combine($current, $part)
        $components.Add($current)
    }
    return $components.ToArray()
}

function Install-GetOwnerSid {
    param($Acl)
    try { return $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $null }
}

function Install-GetAclRules {
    param($Acl)
    return @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
}

function Install-GetUntrustedWriteReason {
    param($Acl, [bool]$AllowTrustedInstaller = $true)
    foreach ($rule in (Install-GetAclRules $Acl)) {
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        $propagation = [int]$rule.PropagationFlags
        if (($propagation -band [int][System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $rights = [int64]$rule.FileSystemRights
        if (($rights -band $DangerousMask) -eq 0) { continue }
        $sid = ''
        try { $sid = $rule.IdentityReference.Value } catch { $sid = [string]$rule.IdentityReference }
        if ($sid -eq $SystemSid -or $sid -eq $AdminsSid) { continue }
        if ($AllowTrustedInstaller -and $sid -eq $TrustedInstallerSid) { continue }
        return "non-administrator SID has write/create/delete/ACL rights: $sid ($($rule.FileSystemRights))"
    }
    return $null
}

function Install-GetTrustedPathProblem {
    param([string]$Path)
    $full = $null
    try { $full = Install-NormalizePath -Path $Path -Label 'path' }
    catch { return $_.Exception.Message }

    $trustedRoot = Install-GetTrustedRootForPath -FullPath $full
    if (-not $trustedRoot) { return "not under a trusted install root (Program Files/Windows): $full" }
    $boundaryProblem = Install-GetRootBoundaryProblem -FullPath $full -TrustedRoot $trustedRoot
    if ($boundaryProblem) { return $boundaryProblem }

    foreach ($component in (Install-GetPathComponents -FullPath $full)) {
        try {
            $attributes = [System.IO.File]::GetAttributes($component)
        } catch [System.IO.FileNotFoundException] { break }
        catch [System.IO.DirectoryNotFoundException] { break }
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return "path contains a reparse point: $component"
        }
        $acl = Get-Acl -LiteralPath $component -ErrorAction Stop
        $owner = Install-GetOwnerSid $acl
        if ($owner -ne $SystemSid -and $owner -ne $AdminsSid -and $owner -ne $TrustedInstallerSid) {
            $ownerText = if ($owner) { $owner } else { 'unknown' }
            return "path component owner is not trusted ($ownerText): $component"
        }
        if (Install-TestSameOrUnder -Path $component -Root $trustedRoot) {
            $writeProblem = Install-GetUntrustedWriteReason -Acl $acl
            if ($writeProblem) { return "path component is user-writable ($component): $writeProblem" }
        }
    }
    return $null
}

function Install-GetDirectoryWriteProblem {
    param([string]$Path, [string]$Label)
    try {
        $attributes = [System.IO.File]::GetAttributes($Path)
    } catch [System.UnauthorizedAccessException] {
        throw "Access denied while reading attributes of ${Label}: $Path. Run this script as administrator."
    }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return "${Label} is a reparse point: $Path"
    }
    if (($attributes -band [System.IO.FileAttributes]::Directory) -eq 0) {
        return "${Label} is not a directory: $Path"
    }
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    } catch [System.UnauthorizedAccessException] {
        throw "Access denied while reading ACL of ${Label}: $Path. Run this script as administrator."
    }
    $owner = Install-GetOwnerSid $acl
    if ($owner -ne $SystemSid -and $owner -ne $AdminsSid -and $owner -ne $TrustedInstallerSid) {
        $ownerText = if ($owner) { $owner } else { 'unknown' }
        return "${Label} owner is not trusted ($ownerText): $Path"
    }
    $writeProblem = Install-GetUntrustedWriteReason -Acl $acl
    if ($writeProblem) { return "${Label} is user-writable: $writeProblem" }
    return $null
}

function Install-TestIsAdministrator {
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Install-TestForbiddenSourceName {
    param([string]$Name)
    $lower = $Name.ToLowerInvariant()
    if ($lower -eq 'devices.json' -or $lower -eq 'unlockserver.ini' -or $lower -eq 'local.cred' -or
        $lower -eq 'cred.entropy' -or $lower -eq 'secrets.dat' -or $lower -eq 'secrets.entropy' -or
        $lower -eq 'phone-keys.dat' -or $lower -eq 'phone-keys.entropy' -or $lower -eq 'logs') {
        return $true
    }
    if ($lower -like '*.ini' -or $lower -like '*.log' -or $lower -like '*.prev' -or $lower -like '*.bak' -or
        $lower -like 'local.cred.*' -or $lower -like 'secrets.*' -or $lower -like 'phone-keys.*') {
        return $true
    }
    return $false
}

function Install-ReadManifest {
    param([string]$ManifestPath, [string]$SourceFull)
    try {
        $text = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.Encoding]::UTF8)
    } catch {
        throw "Unable to read source manifest ${ManifestName}: $($_.Exception.Message)"
    }
    $text = $text.TrimStart([char]0xFEFF)
    if (-not $text.EndsWith("`n")) { throw "Source ${ManifestName} is missing a trailing newline." }
    $lines = @($text -split "`r?`n")
    if ($lines.Count -lt 2 -or $lines[$lines.Count - 1] -ne '') {
        throw "Source ${ManifestName} format is invalid."
    }
    $entries = @{}
    for ($i = 0; $i -lt $lines.Count - 1; $i++) {
        $line = $lines[$i]
        if ($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$') {
            throw "Source ${ManifestName} has an invalid line at $($i + 1)."
        }
        $hash = $Matches[1].ToUpperInvariant()
        $relPath = $Matches[2]
        if ($relPath.Contains('\') -or $relPath.Contains('/') -or $relPath.Contains(':') -or
            $relPath -eq '.' -or $relPath -eq '..' -or $relPath -eq $ManifestName) {
            throw "Source ${ManifestName} lists an unsafe path: $relPath"
        }
        if ($entries.ContainsKey($relPath)) {
            throw "Source ${ManifestName} lists duplicate entry: $relPath"
        }
        $entries[$relPath] = $hash
    }
    foreach ($file in $AllowlistFiles) {
        if (-not $entries.ContainsKey($file)) {
            throw "Source ${ManifestName} is missing required file: $file"
        }
    }
    foreach ($relPath in $entries.Keys) {
        if ($AllowedSourceFiles -notcontains $relPath) {
            throw "Source ${ManifestName} lists unexpected file: $relPath"
        }
        $full = [System.IO.Path]::Combine($SourceFull, $relPath)
        if (-not [System.IO.File]::Exists($full)) {
            throw "Source ${ManifestName} references a missing file: $relPath"
        }
        $actual = Install-GetSha256Hex -Path $full
        if ($actual -ne $entries[$relPath]) {
            throw "Source hash mismatch for ${relPath}: manifest $($entries[$relPath]), actual $actual"
        }
    }
    return $entries
}

# Validates the portable source directory and returns SHA-256 hashes for all allowlist files.
function Install-AssertSource {
    param([string]$SourceDir)
    $sourceFull = Install-NormalizePath -Path $SourceDir -Label 'SourceDir'
    if (-not [System.IO.Directory]::Exists($sourceFull)) {
        throw "Source directory not found: $sourceFull"
    }
    $sourceAttributes = [System.IO.File]::GetAttributes($sourceFull)
    if (($sourceAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Source directory must not be a reparse point: $sourceFull"
    }

    $entries = @(Get-ChildItem -LiteralPath $sourceFull -Force -ErrorAction Stop)
    foreach ($entry in $entries) {
        $name = $entry.Name
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Source contains a reparse point entry: $name"
        }
        if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            throw "Source must not contain directories: $name"
        }
        if (Install-TestForbiddenSourceName -Name $name) {
            throw "Source contains forbidden config/device/log/secret file: $name"
        }
        if ($AllowedSourceFiles -notcontains $name) {
            throw "Source contains unexpected file not in the portable allowlist: $name"
        }
    }

    $hashes = @{}
    foreach ($file in $AllowlistFiles) {
        $full = [System.IO.Path]::Combine($sourceFull, $file)
        if (-not [System.IO.File]::Exists($full)) {
            throw "Source is missing required allowlist file: $file"
        }
        $attributes = [System.IO.File]::GetAttributes($full)
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Source file is a reparse point: $file"
        }
        $hashes[$file] = Install-GetSha256Hex -Path $full
    }

    $manifestPath = [System.IO.Path]::Combine($sourceFull, $ManifestName)
    if ([System.IO.File]::Exists($manifestPath)) {
        $manifestAttributes = [System.IO.File]::GetAttributes($manifestPath)
        if (($manifestAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Source ${ManifestName} is a reparse point."
        }
        $manifestEntries = Install-ReadManifest -ManifestPath $manifestPath -SourceFull $sourceFull
        foreach ($file in $AllowlistFiles) {
            if ($hashes[$file] -ne $manifestEntries[$file]) {
                throw "Source hash mismatch for ${file}: manifest $($manifestEntries[$file]), actual $($hashes[$file])"
            }
        }
    }
    return $hashes
}

function Install-NewInstallDirAcl {
    param([string]$Directory)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($SystemSid)),
        [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $propagation, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($AdminsSid)),
        [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $propagation, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($UsersSid)),
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inherit, $propagation, $allow)))
    return $acl
}

function Install-NewAdminOnlyAcl {
    param([bool]$IsDirectory)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    if ($IsDirectory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    if ($IsDirectory) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
    } else {
        $acl = New-Object System.Security.AccessControl.FileSecurity
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($SystemSid)),
        [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $propagation, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($AdminsSid)),
        [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $propagation, $allow)))
    return $acl
}

function Install-NewRuntimeFileAcl {
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($SystemSid)),
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]::None, $propagation, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($AdminsSid)),
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]::None, $propagation, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($UsersSid)),
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
        [System.Security.AccessControl.InheritanceFlags]::None, $propagation, $allow)))
    return $acl
}

function Install-TestAdminOnlyAcl {
    param($Acl, [string]$OwnerSid, [bool]$IsProtected, [string]$Label)
    if ($OwnerSid -ne $SystemSid -and $OwnerSid -ne $AdminsSid) {
        $ownerText = if ($OwnerSid) { $OwnerSid } else { 'unknown' }
        throw "${Label}: owner is not SYSTEM/Administrators ($ownerText)."
    }
    if (-not $IsProtected) { throw "${Label}: DACL is not protected." }
    $systemFull = $false
    $adminsFull = $false
    foreach ($rule in (Install-GetAclRules $Acl)) {
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        $sid = ''
        try { $sid = $rule.IdentityReference.Value } catch { $sid = '' }
        if ($sid -eq $SystemSid -or $sid -eq $AdminsSid) {
            $rights = [int64]$rule.FileSystemRights
            $isFull = ((($rights -band $FullControlMask) -eq $FullControlMask) -or
                (($rights -band [int64]0x10000000) -ne 0))
            if ($isFull) {
                if ($sid -eq $SystemSid) { $systemFull = $true } else { $adminsFull = $true }
            }
            continue
        }
        throw "${Label}: non-administrator SID has an Allow ACE: $sid ($($rule.FileSystemRights))."
    }
    if (-not $systemFull) { throw "${Label}: missing SYSTEM FullControl." }
    if (-not $adminsFull) { throw "${Label}: missing Administrators FullControl." }
}

function Install-TestInstallDirAcl {
    param($Acl, [string]$OwnerSid, [bool]$IsProtected, [string]$Label)
    if ($OwnerSid -ne $SystemSid -and $OwnerSid -ne $AdminsSid -and $OwnerSid -ne $TrustedInstallerSid) {
        $ownerText = if ($OwnerSid) { $OwnerSid } else { 'unknown' }
        throw "${Label}: owner is not trusted ($ownerText)."
    }
    if (-not $IsProtected) { throw "${Label}: DACL is not protected." }
    $systemFull = $false
    $adminsFull = $false
    foreach ($rule in (Install-GetAclRules $Acl)) {
        if ([string]$rule.AccessControlType -ne 'Allow') { continue }
        $sid = ''
        try { $sid = $rule.IdentityReference.Value } catch { $sid = '' }
        if ($sid -eq $SystemSid -or $sid -eq $AdminsSid) {
            $rights = [int64]$rule.FileSystemRights
            if ((($rights -band $FullControlMask) -eq $FullControlMask) -or
                (($rights -band [int64]0x10000000) -ne 0)) {
                if ($sid -eq $SystemSid) { $systemFull = $true } else { $adminsFull = $true }
            }
            continue
        }
        $rights = [int64]$rule.FileSystemRights
        if (($rights -band $DangerousMask) -ne 0) {
            throw "${Label}: non-administrator SID $sid has write/create/delete/ACL rights ($($rule.FileSystemRights))."
        }
    }
    if (-not $systemFull) { throw "${Label}: missing SYSTEM FullControl." }
    if (-not $adminsFull) { throw "${Label}: missing Administrators FullControl." }
}

function Install-TestTrustedOwner {
    param([string]$Path, [string]$Label, [bool]$AllowTrustedInstaller = $true)
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner = Install-GetOwnerSid $acl
    $trusted = ($owner -eq $SystemSid) -or ($owner -eq $AdminsSid) -or
        ($AllowTrustedInstaller -and $owner -eq $TrustedInstallerSid)
    if (-not $trusted) {
        $ownerText = if ($owner) { $owner } else { 'unknown' }
        throw "${Label}: owner is not trusted ($ownerText): $Path"
    }
}

function Install-SetDirectoryAcl {
    param([string]$Path, [bool]$AdminOnly)
    $attributes = [System.IO.File]::GetAttributes($Path)
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to set ACL on reparse point: $Path" }
    if (($attributes -band [System.IO.FileAttributes]::Directory) -eq 0) { throw "Not a directory: $Path" }
    # Validate owner before changing the DACL so an untrusted owner is never silently trusted.
    Install-TestTrustedOwner -Path $Path -Label "directory '$Path'" -AllowTrustedInstaller (-not $AdminOnly)
    $acl = if ($AdminOnly) { Install-NewAdminOnlyAcl -IsDirectory $true } else { Install-NewInstallDirAcl -Directory $Path }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $applied = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner = Install-GetOwnerSid $applied
    if ($AdminOnly) {
        Install-TestAdminOnlyAcl -Acl $applied -OwnerSid $owner -IsProtected ([bool]$applied.AreAccessRulesProtected) -Label "directory '$Path'"
    } else {
        Install-TestInstallDirAcl -Acl $applied -OwnerSid $owner -IsProtected ([bool]$applied.AreAccessRulesProtected) -Label "install directory '$Path'"
    }
}

function Install-SetFileAcl {
    param([string]$Path, [bool]$AdminOnly)
    $attributes = [System.IO.File]::GetAttributes($Path)
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to set ACL on reparse point: $Path" }
    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { throw "Not a file: $Path" }
    # Validate owner before changing the DACL so an untrusted owner is never silently trusted.
    Install-TestTrustedOwner -Path $Path -Label "file '$Path'" -AllowTrustedInstaller (-not $AdminOnly)
    $acl = if ($AdminOnly) { Install-NewAdminOnlyAcl -IsDirectory $false } else { Install-NewRuntimeFileAcl }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $applied = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner = Install-GetOwnerSid $applied
    if ($AdminOnly) {
        Install-TestAdminOnlyAcl -Acl $applied -OwnerSid $owner -IsProtected ([bool]$applied.AreAccessRulesProtected) -Label "file '$Path'"
    } else {
        $writeProblem = Install-GetUntrustedWriteReason -Acl $applied
        if ($writeProblem) { throw "file '$Path' still has non-administrator write rights after tightening: $writeProblem" }
    }
}

# Copy the allowlist from the (possibly user-writable) source into an already-created
# admin-only staging directory, verifying every staged hash against the baseline captured
# from the preflight validation/manifest BEFORE any copy. Any mismatch fails before the
# target installation directory is modified with new program files.
function Install-StageSourceFiles {
    param([string]$SourceFull, [string]$StagingFull, [hashtable]$ExpectedHashes)
    foreach ($file in $AllowlistFiles) {
        $src = [System.IO.Path]::Combine($SourceFull, $file)
        $staged = [System.IO.Path]::Combine($StagingFull, $file)
        if ([System.IO.File]::Exists($staged) -or [System.IO.Directory]::Exists($staged)) {
            throw "Staging directory already contains ${file}."
        }
        try {
            [System.IO.File]::Copy($src, $staged, $false)
        } catch {
            throw "Failed to stage ${file} from source. The file may have been removed or is unreadable. Detail: $($_.Exception.Message)"
        }
        $stagedHash = Install-GetSha256Hex -Path $staged
        if (-not $ExpectedHashes.ContainsKey($file) -or $stagedHash -ne $ExpectedHashes[$file]) {
            $expected = if ($ExpectedHashes.ContainsKey($file)) { $ExpectedHashes[$file] } else { '<missing>' }
            throw "Staged hash mismatch for ${file}: expected $expected, got $stagedHash"
        }
    }
}

function Install-RemoveStaging {
    param([string]$StagingFull)
    if ([string]::IsNullOrWhiteSpace($StagingFull)) { return }
    try {
        if ([System.IO.Directory]::Exists($StagingFull)) {
            Remove-Item -LiteralPath $StagingFull -Recurse -Force -ErrorAction Stop
        }
    } catch {
        # Best-effort cleanup after a failed install; never hide the original error.
    }
}

# Tighten only the ACLs of existing config/device/key/log entries inside InstallDir.
# File contents are never read or modified.
function Install-ProtectExistingData {
    param([string]$InstallFull)
    $logDir = [System.IO.Path]::Combine($InstallFull, 'Logs')
    $names = @('unlockserver.ini', 'devices.json', 'phone-keys.dat', 'phone-keys.entropy',
        'local.cred', 'cred.entropy', 'secrets.dat', 'secrets.entropy')
    $entries = @(Get-ChildItem -LiteralPath $InstallFull -Force -ErrorAction Stop)
    foreach ($entry in $entries) {
        $name = $entry.Name
        $isTarget = $false
        if ($names -contains $name.ToLowerInvariant()) { $isTarget = $true }
        elseif ($name.ToLowerInvariant() -like '*.log' -or $name.ToLowerInvariant() -like '*.prev' -or
            $name.ToLowerInvariant() -like 'local.cred.*') { $isTarget = $true }
        if (-not $isTarget) { continue }
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to tighten reparse-point data entry: $name"
        }
        if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            throw "Unexpected directory where a data file was expected: $name"
        }
        Install-SetFileAcl -Path $entry.FullName -AdminOnly $true
        Write-Host "Tightened existing data file ACL (content preserved): $($entry.FullName)"
    }

    if ([System.IO.Directory]::Exists($logDir)) {
        $logAttributes = [System.IO.File]::GetAttributes($logDir)
        if (($logAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to tighten reparse-point Logs directory: $logDir"
        }
        Install-SetDirectoryAcl -Path $logDir -AdminOnly $true
        foreach ($entry in @(Get-ChildItem -LiteralPath $logDir -Force -ErrorAction Stop)) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to tighten reparse-point log entry: $($entry.FullName)"
            }
            if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                throw "Unexpected subdirectory in Logs: $($entry.FullName)"
            }
            Install-SetFileAcl -Path $entry.FullName -AdminOnly $true
        }
        Write-Host "Tightened existing Logs directory and file ACLs (content preserved): $logDir"
    }
}

function Invoke-InstallLocal {
    if (-not (Install-TestIsAdministrator)) {
        throw 'Administrator privileges are required. Run this script from an elevated administrator PowerShell (需要管理员权限).'
    }

    $sourceFull = Install-NormalizePath -Path $SourceDir -Label 'SourceDir'
    $installFull = Install-NormalizePath -Path $InstallDir -Label 'InstallDir'
    $defaultInstallFull = Install-NormalizePath -Path (Join-Path $env:ProgramFiles 'UnlockServer') -Label 'default InstallDir'
    $isDefaultInstallDir = [string]::Equals($installFull, $defaultInstallFull, [System.StringComparison]::OrdinalIgnoreCase)

    $pathProblem = Install-GetTrustedPathProblem -Path $installFull
    if ($pathProblem) { throw "InstallDir is not trusted: $pathProblem" }

    $installExists = [System.IO.Directory]::Exists($installFull)
    if (-not $installExists -and [System.IO.File]::Exists($installFull)) {
        throw "InstallDir path exists but is not a directory: $installFull"
    }
    if ($installExists) {
        $dirProblem = Install-GetDirectoryWriteProblem -Path $installFull -Label 'InstallDir'
        if ($dirProblem) { throw "InstallDir is not trusted: $dirProblem" }
        if (-not $isDefaultInstallDir) {
            # Custom existing directories must already be administrator-only writable.
            $attributes = [System.IO.File]::GetAttributes($installFull)
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Custom InstallDir must not be a reparse point: $installFull"
            }
        }
    }

    # Read-only source validation before any system change.
    $sourceHashes = Install-AssertSource -SourceDir $sourceFull

    $running = @(Get-Process -Name 'UnlockServer' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        throw 'UnlockServer is running. Close UnlockServer before installing so program files are not locked.'
    }

    $stagingDir = $null
    $tempTargets = New-Object System.Collections.Generic.List[string]
    $createdTargetFiles = New-Object System.Collections.Generic.List[string]
    $createdInstallDir = $false
    $installCompleted = $false
    try {
        if (-not $installExists) {
            try {
                New-Item -ItemType Directory -Path $installFull -Force -ErrorAction Stop | Out-Null
                $createdInstallDir = $true
            } catch {
                throw "Failed to create InstallDir ${installFull}: $($_.Exception.Message)"
            }
        }
        Install-SetDirectoryAcl -Path $installFull -AdminOnly $false
        Write-Host "Install directory ACL set (SYSTEM/Administrators FullControl, Users ReadAndExecute, protected): $installFull"

        Install-ProtectExistingData -InstallFull $installFull

        # Stage all allowlist files into an admin-only directory under the protected InstallDir.
        # $sourceHashes was captured from the preflight manifest/source read before any copy and is
        # the hash baseline for staged files. SourceDir is user-writable, so source files are never
        # copied directly to a target program path; staged hashes must all verify first.
        $stagingDir = [System.IO.Path]::Combine($installFull, ('.install-staging-' + [guid]::NewGuid().ToString('N')))
        try {
            New-Item -ItemType Directory -Path $stagingDir -ErrorAction Stop | Out-Null
        } catch {
            throw "Failed to create staging directory ${stagingDir}: $($_.Exception.Message)"
        }
        Install-SetDirectoryAcl -Path $stagingDir -AdminOnly $true
        Install-StageSourceFiles -SourceFull $sourceFull -StagingFull $stagingDir -ExpectedHashes $sourceHashes
        Write-Host 'Source files staged into an admin-only directory and SHA-256 verified.'

        foreach ($file in $AllowlistFiles) {
            $staged = [System.IO.Path]::Combine($stagingDir, $file)
            $dst = [System.IO.Path]::Combine($installFull, $file)
            $dstExisted = [System.IO.File]::Exists($dst)
            if (-not $dstExisted -and [System.IO.Directory]::Exists($dst)) {
                throw "Destination path is a directory, refusing to overwrite with file: $dst"
            }
            if ($dstExisted) {
                $dstAttributes = [System.IO.File]::GetAttributes($dst)
                if (($dstAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Refusing to overwrite reparse point destination: $dst"
                }
                if (($dstAttributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                    throw "Destination path is a directory, refusing to overwrite with file: $dst"
                }
                Install-TestTrustedOwner -Path $dst -Label 'existing destination file' -AllowTrustedInstaller $true
            }

            $tempDst = [System.IO.Path]::Combine($installFull, ('.install-tmp-' + [guid]::NewGuid().ToString('N') + '-' + $file))
            $tempTargets.Add($tempDst)
            try {
                [System.IO.File]::Copy($staged, $tempDst, $false)
            } catch {
                throw "Failed to prepare target temp file for ${file}. The target may be locked; close UnlockServer and run this script as administrator. Detail: $($_.Exception.Message)"
            }
            Install-SetFileAcl -Path $tempDst -AdminOnly $false
            $tempHash = Install-GetSha256Hex -Path $tempDst
            if ($tempHash -ne $sourceHashes[$file]) {
                throw "Target temp hash mismatch for ${file}: expected $($sourceHashes[$file]), got $tempHash"
            }
            try {
                if ($dstExisted) {
                    [System.IO.File]::Replace($tempDst, $dst, $null, $true)
                } else {
                    [System.IO.File]::Move($tempDst, $dst)
                }
            } catch {
                throw "Failed to install ${file} to ${dst}. The file may be in use or locked; close UnlockServer and run this script as administrator. Detail: $($_.Exception.Message)"
            }
            Install-SetFileAcl -Path $dst -AdminOnly $false
            $installedHash = Install-GetSha256Hex -Path $dst
            if ($installedHash -ne $sourceHashes[$file]) {
                throw "Post-install hash mismatch for ${file}: expected $($sourceHashes[$file]), got $installedHash"
            }
            if (-not $dstExisted) { $createdTargetFiles.Add($dst) }
            Write-Host "Installed and verified: $file"
        }
        $installCompleted = $true
    } finally {
        foreach ($temp in @($tempTargets)) {
            try {
                if ($temp -and [System.IO.File]::Exists($temp)) {
                    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
                }
            } catch { }
        }
        if ($stagingDir) { Install-RemoveStaging -StagingFull $stagingDir }
        if (-not $installCompleted) {
            foreach ($created in @($createdTargetFiles)) {
                try {
                    if ($created -and [System.IO.File]::Exists($created)) {
                        Remove-Item -LiteralPath $created -Force -ErrorAction SilentlyContinue
                    }
                } catch { }
            }
            if ($createdInstallDir -and [System.IO.Directory]::Exists($installFull)) {
                try {
                    if (@(Get-ChildItem -LiteralPath $installFull -Force -ErrorAction Stop).Count -eq 0) {
                        Remove-Item -LiteralPath $installFull -Force -ErrorAction Stop
                    }
                } catch { }
            }
        }
    }

    Write-Host ''
    Write-Host "Install complete: $installFull" -ForegroundColor Green
    Write-Host 'Existing config/device/key/log files were always preserved (ACL tightened only; -PreserveExistingConfig accepted for clarity).'
    Write-Host 'Next steps:'
    Write-Host '  1. Start UnlockServer.exe as administrator and re-enable local unlock (local credential provider).'
    Write-Host '  2. Restart Windows so LogonUI reloads the new credential provider.'
    Write-Host '  3. Run scripts\verify-install-acl.ps1 from an elevated administrator PowerShell.'
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-InstallLocal
        exit 0
    } catch {
        Write-Host "Install FAILED: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}
