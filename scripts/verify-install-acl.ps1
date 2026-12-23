[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'UnlockServer'),
    [string]$DataDir = (Join-Path $env:ProgramData 'UnlockServer')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Install ACL / task / Provider registration verification.
# Exit codes: 0 = all checks passed; 1 = one or more checks failed;
# 2 = permission/precondition problem (run from an elevated administrator PowerShell).
# Only paths, owners and ACL/task/registry metadata are printed; file contents are never read.

$SystemSid = 'S-1-5-18'
$AdminsSid = 'S-1-5-32-544'
$TrustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$ProviderClsid = '{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}'
$TaskName = 'UnlockServer'
$RequiredFiles = @(
    'UnlockServer.exe',
    'UnlockServer.exe.config',
    'UnlockServer.Provider.dll',
    'InTheHand.Net.Bluetooth.dll',
    'Interop.TaskScheduler.dll',
    'System.Runtime.WindowsRuntime.dll',
    'Windows.winmd'
)
$DataConfigFiles = @('unlockserver.ini', 'devices.json', 'phone-keys.dat')
$FullControlMask = [int64][System.Security.AccessControl.FileSystemRights]::FullControl
$DangerousMask = [int64]0x00000002 -bor [int64]0x00000004 -bor [int64]0x00000010 -bor [int64]0x00000040 -bor
    [int64]0x00000100 -bor [int64]0x00010000 -bor [int64]0x00040000 -bor [int64]0x00080000 -bor
    [int64]0x10000000 -bor [int64]0x40000000

# Shared system directories under trusted roots must never be accepted as InstallDir.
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

$script:Problems = 0
$script:AccessDenied = $false

function Verify-WriteProblem {
    param([string]$Message)
    $script:Problems++
    Write-Host "  [FAIL] $Message" -ForegroundColor Red
}

function Verify-WritePass {
    param([string]$Message)
    Write-Host "  [PASS] $Message" -ForegroundColor Green
}

function Verify-WriteNote {
    param([string]$Message)
    Write-Host "  [NOTE] $Message" -ForegroundColor Yellow
}

function Verify-AddAccessDenied {
    param([string]$Message)
    $script:AccessDenied = $true
    Write-Host "  [WARN] $Message" -ForegroundColor Yellow
}

function Verify-TestIsAdministrator {
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Verify-NormalizePath {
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

function Verify-TestSameOrUnder {
    param([string]$Path, [string]$Root)
    if ([string]::IsNullOrEmpty($Path) -or [string]::IsNullOrEmpty($Root)) { return $false }
    if ([string]::Equals($Path, $Root, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $Path.StartsWith($Root + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

function Verify-GetTrustedRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:WINDIR, $env:SystemRoot)) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        try {
            $root = Verify-NormalizePath -Path $candidate -Label 'trusted root'
            if ($root.Length -ge 3) { $roots.Add($root) }
        } catch { }
    }
    return @($roots | Sort-Object -Unique | Sort-Object Length -Descending)
}

function Verify-GetTrustedRootForPath {
    param([string]$FullPath)
    foreach ($root in (Verify-GetTrustedRoots)) {
        if (Verify-TestSameOrUnder -Path $FullPath -Root $root) { return $root }
    }
    return $null
}

function Verify-GetRootBoundaryProblem {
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
        try { $windowsRoots += (Verify-NormalizePath -Path $candidate -Label 'Windows root') } catch { }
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

function Verify-GetPathComponents {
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

function Verify-GetOwnerSid {
    param($Acl)
    try { return $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $null }
}

function Verify-GetAclRules {
    param($Acl)
    return @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
}

function Verify-GetUntrustedWriteReason {
    param($Acl, [bool]$AllowTrustedInstaller = $true)
    foreach ($rule in (Verify-GetAclRules $Acl)) {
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

# Returns a list of problems for a path chain relative to trusted install roots.
function Verify-GetPathProblems {
    param([string]$Path)
    $problems = New-Object System.Collections.Generic.List[string]
    $full = $null
    try { $full = Verify-NormalizePath -Path $Path -Label 'path' }
    catch {
        $problems.Add($_.Exception.Message)
        return $problems.ToArray()
    }
    $trustedRoot = Verify-GetTrustedRootForPath -FullPath $full
    if (-not $trustedRoot) {
        $problems.Add("not under a trusted install root (Program Files/Windows): $full")
        return $problems.ToArray()
    }
    $boundaryProblem = Verify-GetRootBoundaryProblem -FullPath $full -TrustedRoot $trustedRoot
    if ($boundaryProblem) {
        $problems.Add($boundaryProblem)
        return $problems.ToArray()
    }
    foreach ($component in (Verify-GetPathComponents -FullPath $full)) {
        try {
            $attributes = [System.IO.File]::GetAttributes($component)
        } catch [System.IO.FileNotFoundException] { break }
        catch [System.IO.DirectoryNotFoundException] { break }
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $problems.Add("path contains a reparse point: $component")
            break
        }
        $acl = Get-Acl -LiteralPath $component -ErrorAction Stop
        $owner = Verify-GetOwnerSid $acl
        if ($owner -ne $SystemSid -and $owner -ne $AdminsSid -and $owner -ne $TrustedInstallerSid) {
            $ownerText = if ($owner) { $owner } else { 'unknown' }
            $problems.Add("path component owner is not trusted ($ownerText): $component")
        }
        if (Verify-TestSameOrUnder -Path $component -Root $trustedRoot) {
            $writeProblem = Verify-GetUntrustedWriteReason -Acl $acl
            if ($writeProblem) { $problems.Add("path component is user-writable ($component): $writeProblem") }
        }
    }
    return $problems.ToArray()
}

function Verify-GetInstallDirAclProblems {
    param($Acl, [string]$OwnerSid, [bool]$IsProtected)
    $problems = New-Object System.Collections.Generic.List[string]
    if ($OwnerSid -ne $SystemSid -and $OwnerSid -ne $AdminsSid -and $OwnerSid -ne $TrustedInstallerSid) {
        $ownerText = if ($OwnerSid) { $OwnerSid } else { 'unknown' }
        $problems.Add("install directory owner is not trusted ($ownerText)")
    }
    if (-not $IsProtected) {
        $problems.Add('install directory DACL is not protected (inheritance is enabled)')
    }
    $systemFull = $false
    $adminsFull = $false
    foreach ($rule in (Verify-GetAclRules $Acl)) {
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
            $problems.Add("install directory: non-admin $sid has write/create/delete/ACL rights ($($rule.FileSystemRights)); normal users must not be able to write")
        }
    }
    if (-not $systemFull) { $problems.Add('install directory: SYSTEM FullControl Allow ACE is missing') }
    if (-not $adminsFull) { $problems.Add('install directory: Administrators FullControl Allow ACE is missing') }
    return $problems.ToArray()
}

function Verify-GetAdminOnlyProblems {
    param($Acl, [string]$OwnerSid, [bool]$IsProtected, [string]$Label)
    $problems = New-Object System.Collections.Generic.List[string]
    if ($OwnerSid -ne $SystemSid -and $OwnerSid -ne $AdminsSid) {
        $ownerText = if ($OwnerSid) { $OwnerSid } else { 'unknown' }
        $problems.Add("${Label}: owner is $ownerText, expected SYSTEM/Administrators")
    }
    if (-not $IsProtected) {
        $problems.Add("${Label}: DACL is not protected (inheritance is enabled)")
    }
    $systemFull = $false
    $adminsFull = $false
    foreach ($rule in (Verify-GetAclRules $Acl)) {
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
            $problems.Add("${Label}: non-admin $sid has write/create/delete/ACL rights ($($rule.FileSystemRights)); admin-only DACL expected")
        } else {
            $problems.Add("${Label}: non-admin $sid has an Allow ACE ($($rule.FileSystemRights)); admin-only DACL expected")
        }
    }
    if (-not $systemFull) { $problems.Add("${Label}: SYSTEM FullControl Allow ACE is missing") }
    if (-not $adminsFull) { $problems.Add("${Label}: Administrators FullControl Allow ACE is missing") }
    return $problems.ToArray()
}

# Path-only check for a scheduled task action and a Provider InprocServer32 path.
function Verify-GetSubpathProblem {
    param([string]$ActionPath, [string]$InstallDir, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($ActionPath)) { return "$Label path is empty" }
    if ($ActionPath.Contains('%')) { return "$Label path contains unexpanded environment variables: $ActionPath" }
    $normalized = $null
    try { $normalized = Verify-NormalizePath -Path $ActionPath -Label $Label }
    catch { return "$Label path is invalid: $($_.Exception.Message)" }
    if (-not (Verify-TestSameOrUnder -Path $normalized -Root $InstallDir)) {
        return "$Label path is not under InstallDir ($InstallDir): $normalized"
    }
    $pathProblems = @(Verify-GetPathProblems -Path $normalized)
    if ($pathProblems.Count -gt 0) {
        return "$Label path is not in a trusted non-writable location ($normalized): $($pathProblems -join '; ')"
    }
    return $null
}

function Verify-TestAdminOnlyPath {
    param([string]$LiteralPath, [string]$Label, [bool]$ExpectDirectory)
    try {
        $attributes = [System.IO.File]::GetAttributes($LiteralPath)
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while reading attributes of ${Label}: $LiteralPath. Run this script from an elevated administrator PowerShell."
        return
    } catch [System.IO.FileNotFoundException] {
        Verify-WriteProblem "${Label}: path not found: $LiteralPath"
        return
    }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Verify-WriteProblem "${Label}: reparse point is not allowed"
        return
    }
    $isDirectory = (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
    if ($isDirectory -ne $ExpectDirectory) {
        if ($ExpectDirectory) { Verify-WriteProblem "${Label}: expected a directory" }
        else { Verify-WriteProblem "${Label}: expected a regular file" }
        return
    }
    try {
        $acl = Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while reading ACL of ${Label}: $LiteralPath. Run this script from an elevated administrator PowerShell."
        return
    }
    $owner = Verify-GetOwnerSid $acl
    $problems = @(Verify-GetAdminOnlyProblems -Acl $acl -OwnerSid $owner -IsProtected ([bool]$acl.AreAccessRulesProtected) -Label $Label)
    if ($problems.Count -gt 0) {
        foreach ($problem in $problems) { Verify-WriteProblem $problem }
        return
    }
    Verify-WritePass "${Label}: owner=$owner protected=True admin-only"
}

function Verify-GetPathKind {
    param([string]$LiteralPath, [string]$Label)
    try {
        $attributes = [System.IO.File]::GetAttributes($LiteralPath)
    } catch [System.IO.FileNotFoundException] {
        return 'Missing'
    } catch [System.IO.DirectoryNotFoundException] {
        return 'Missing'
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while checking ${Label}: $LiteralPath. Run this script from an elevated administrator PowerShell."
        return 'Denied'
    } catch {
        Verify-WriteProblem "Unable to inspect ${Label}: $LiteralPath ($($_.Exception.Message))"
        return 'Error'
    }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 'Reparse' }
    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { return 'Directory' }
    return 'File'
}

function Verify-TestRequiredFile {
    param([string]$LiteralPath, [string]$Label)
    try {
        $attributes = [System.IO.File]::GetAttributes($LiteralPath)
    } catch [System.IO.FileNotFoundException] {
        Verify-WriteProblem "${Label}: required file is missing"
        return
    } catch [System.IO.DirectoryNotFoundException] {
        Verify-WriteProblem "${Label}: required file is missing"
        return
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while reading attributes of ${Label}. Run this script from an elevated administrator PowerShell."
        return
    } catch {
        Verify-WriteProblem "Unable to inspect ${Label}: $($_.Exception.Message)"
        return
    }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Verify-WriteProblem "${Label}: reparse point is not allowed"
        return
    }
    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        Verify-WriteProblem "${Label}: expected a regular file"
        return
    }
    try {
        $acl = Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while reading ACL of ${Label}. Run this script from an elevated administrator PowerShell."
        return
    } catch {
        Verify-WriteProblem "Unable to read ACL of ${Label}: $($_.Exception.Message)"
        return
    }
    $owner = Verify-GetOwnerSid $acl
    if ($owner -ne $SystemSid -and $owner -ne $AdminsSid -and $owner -ne $TrustedInstallerSid) {
        $ownerText = if ($owner) { $owner } else { 'unknown' }
        Verify-WriteProblem "${Label}: owner is not trusted ($ownerText)"
        return
    }
    $writeProblem = Verify-GetUntrustedWriteReason -Acl $acl
    if ($writeProblem) {
        Verify-WriteProblem "${Label}: $writeProblem"
        return
    }
    $ownerText = if ($owner) { $owner } else { 'unknown' }
    Verify-WritePass "${Label}: exists non-reparse owner=$ownerText no non-admin write"
}

function Verify-TestTask {
    param([string]$InstallFull, [scriptblock]$TaskQuery)
    if (-not $TaskQuery) {
        # -ErrorAction Stop turns "not found" into ObjectNotFound; permission/RPC/service errors
        # must not be swallowed as "task absent".
        $TaskQuery = { param([string]$Name) Get-ScheduledTask -TaskName $Name -ErrorAction Stop }
    }
    $task = $null
    try {
        $task = & $TaskQuery $TaskName
    } catch {
        $exception = $_.Exception
        $category = ''
        try { $category = [string]$_.CategoryInfo.Category } catch { }
        $isAccessDenied = $false
        for ($ex = $exception; $ex -ne $null; $ex = $ex.InnerException) {
            if ($ex -is [System.UnauthorizedAccessException] -or
                $ex -is [System.Security.SecurityException] -or
                $ex.HResult -eq -2147024891) {
                $isAccessDenied = $true
                break
            }
        }
        if ($isAccessDenied -or $category -eq 'PermissionDenied' -or $category -eq 'SecurityError') {
            Verify-AddAccessDenied "Access denied while querying scheduled task ${TaskName}. Run this script from an elevated administrator PowerShell."
            return
        }
        if ($category -eq 'ObjectNotFound' -or $exception -is [System.Management.Automation.ItemNotFoundException] -or
            $category -eq 'ResourceUnavailable') {
            if ($category -eq 'ResourceUnavailable') {
                Verify-WriteProblem "Unable to query scheduled task ${TaskName}: $($exception.Message)"
                return
            }
            Verify-WritePass "scheduled task ${TaskName}: not present (skipped)"
            return
        }
        Verify-WriteProblem "Unable to query scheduled task ${TaskName}: $($exception.Message)"
        return
    }
    if ($null -eq $task) {
        Verify-WritePass "scheduled task ${TaskName}: not present (skipped)"
        return
    }
    $execActions = @($task.Actions | Where-Object { $_.Execute })
    if ($execActions.Count -eq 0) {
        Verify-WriteProblem "scheduled task ${TaskName}: no executable action found"
        return
    }
    foreach ($action in $execActions) {
        $actionPath = [string]$action.Execute
        $problem = Verify-GetSubpathProblem -ActionPath $actionPath -InstallDir $InstallFull -Label 'scheduled task action'
        if ($problem) {
            Verify-WriteProblem "scheduled task ${TaskName}: $problem"
        } else {
            Verify-WritePass "scheduled task ${TaskName}: action is under InstallDir and not user-writable ($actionPath)"
        }
    }
}

function Verify-TestProviderRegistry {
    param([string]$InstallFull)
    $regPath = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$ProviderClsid\InprocServer32"
    $key = $null
    try {
        $key = Get-Item -LiteralPath $regPath -ErrorAction Stop
    } catch {
        $category = ''
        try { $category = [string]$_.CategoryInfo.Category } catch { }
        if ($category -eq 'ObjectNotFound' -or $_.Exception -is [System.Management.Automation.ItemNotFoundException]) {
            Verify-WriteProblem "Provider registry InprocServer32 is missing: HKLM\SOFTWARE\Classes\CLSID\$ProviderClsid\InprocServer32"
            return
        }
        Verify-AddAccessDenied "Unable to read Provider registry InprocServer32 ($($_.Exception.Message)). Run this script from an elevated administrator PowerShell."
        return
    }
    if ($null -eq $key) {
        Verify-WriteProblem "Provider registry InprocServer32 is missing: HKLM\SOFTWARE\Classes\CLSID\$ProviderClsid\InprocServer32"
        return
    }
    $value = [string]$key.GetValue('')
    if ([string]::IsNullOrWhiteSpace($value)) {
        Verify-WriteProblem "Provider registry InprocServer32 value is empty"
        return
    }
    $problem = $null
    try {
        $problem = Verify-GetSubpathProblem -ActionPath $value -InstallDir $InstallFull -Label 'Provider InprocServer32'
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while checking Provider InprocServer32 path ($value). Run this script from an elevated administrator PowerShell."
        return
    } catch {
        Verify-WriteProblem "Unable to check Provider InprocServer32 path ($value): $($_.Exception.Message)"
        return
    }
    if ($problem) {
        Verify-WriteProblem $problem
        return
    }
    try {
        $normalized = Verify-NormalizePath -Path $value -Label 'Provider InprocServer32'
    } catch {
        Verify-WriteProblem "Provider InprocServer32 path is invalid: $value"
        return
    }
    try {
        $attributes = [System.IO.File]::GetAttributes($normalized)
    } catch [System.IO.FileNotFoundException] {
        Verify-WriteProblem "Provider InprocServer32 file is missing: $normalized"
        return
    } catch [System.IO.DirectoryNotFoundException] {
        Verify-WriteProblem "Provider InprocServer32 file is missing: $normalized"
        return
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while checking Provider InprocServer32 file ($normalized). Run this script from an elevated administrator PowerShell."
        return
    } catch {
        Verify-WriteProblem "Unable to inspect Provider InprocServer32 file ($normalized): $($_.Exception.Message)"
        return
    }
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Verify-WriteProblem "Provider InprocServer32 file is a reparse point: $normalized"
        return
    }
    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        Verify-WriteProblem "Provider InprocServer32 path is not a file: $normalized"
        return
    }
    Verify-WritePass "Provider registry InprocServer32 is under InstallDir and not user-writable ($normalized)"
}

function Invoke-VerifyInstallAcl {
    param(
        [string]$InstallDirPath = $InstallDir,
        [string]$DataDirPath = $DataDir,
        [switch]$SkipAdministratorCheck
    )
    if (-not $SkipAdministratorCheck -and -not (Verify-TestIsAdministrator)) {
        Write-Host 'Install ACL verification requires administrator privileges. Run this script from an elevated administrator PowerShell (需要管理员权限).' -ForegroundColor Yellow
        return 2
    }

    $installFull = $null
    try {
        $installFull = Verify-NormalizePath -Path $InstallDirPath -Label 'InstallDir'
    } catch {
        Verify-WriteProblem "Invalid InstallDir: $($_.Exception.Message)"
        Write-Host "Install ACL check FAILED ($($script:Problems) problem(s))." -ForegroundColor Red
        return 1
    }

    Write-Host "Install ACL verification: $installFull"

    $pathProblems = @()
    try {
        $pathProblems = @(Verify-GetPathProblems -Path $installFull)
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while checking InstallDir path ACLs. Run this script from an elevated administrator PowerShell."
    } catch {
        Verify-WriteProblem "Unable to check InstallDir path: $($_.Exception.Message)"
    }
    foreach ($problem in $pathProblems) { Verify-WriteProblem "install directory path: $problem" }
    if ($pathProblems.Count -eq 0) { Verify-WritePass 'install directory is under a trusted install root' }

    $installKind = Verify-GetPathKind -LiteralPath $installFull -Label 'install directory'
    if ($installKind -eq 'Missing') {
        Verify-WriteProblem "install directory not found: $installFull"
    } elseif ($installKind -eq 'Denied' -or $installKind -eq 'Error') {
        # Access denied or inspection failure was already recorded; never treat it as absent.
    } elseif ($installKind -eq 'Reparse') {
        Verify-WriteProblem 'install directory is a reparse point'
    } elseif ($installKind -ne 'Directory') {
        Verify-WriteProblem 'install directory path is not a directory'
    } else {
        try {
            $dirAcl = Get-Acl -LiteralPath $installFull -ErrorAction Stop
            $dirOwner = Verify-GetOwnerSid $dirAcl
            $dirAclProblems = @(Verify-GetInstallDirAclProblems -Acl $dirAcl -OwnerSid $dirOwner -IsProtected ([bool]$dirAcl.AreAccessRulesProtected))
            if ($dirAclProblems.Count -gt 0) {
                foreach ($problem in $dirAclProblems) { Verify-WriteProblem $problem }
            } else {
                Verify-WritePass "install directory ACL: owner=$dirOwner protected=True no non-admin write"
            }
        } catch [System.UnauthorizedAccessException] {
            Verify-AddAccessDenied "Access denied while reading InstallDir ACL. Run this script from an elevated administrator PowerShell."
        } catch {
            Verify-WriteProblem "Unable to read InstallDir ACL: $($_.Exception.Message)"
        }

        foreach ($file in $RequiredFiles) {
            Verify-TestRequiredFile -LiteralPath ([System.IO.Path]::Combine($installFull, $file)) -Label "required file '$file'"
        }

        foreach ($name in $DataConfigFiles) {
            $target = [System.IO.Path]::Combine($installFull, $name)
            $targetKind = Verify-GetPathKind -LiteralPath $target -Label "'$name'"
            if ($targetKind -eq 'Missing' -or $targetKind -eq 'Denied' -or $targetKind -eq 'Error') { continue }
            Verify-TestAdminOnlyPath -LiteralPath $target -Label "'$name'" -ExpectDirectory $false
        }

        $logsDir = [System.IO.Path]::Combine($installFull, 'Logs')
        $logsKind = Verify-GetPathKind -LiteralPath $logsDir -Label "'Logs'"
        if ($logsKind -eq 'Missing' -or $logsKind -eq 'Denied' -or $logsKind -eq 'Error') {
            # Absent, or access/inspection failure was already recorded.
        } elseif ($logsKind -eq 'Reparse') {
            Verify-WriteProblem "'Logs': reparse point is not allowed"
        } elseif ($logsKind -eq 'File') {
            Verify-WriteProblem "'Logs': expected a directory but found a file"
        } elseif ($logsKind -eq 'Directory') {
            Verify-TestAdminOnlyPath -LiteralPath $logsDir -Label "'Logs' directory" -ExpectDirectory $true
            $logEntries = @()
            try {
                $logEntries = @(Get-ChildItem -LiteralPath $logsDir -Force -ErrorAction Stop | Sort-Object Name)
            } catch [System.UnauthorizedAccessException] {
                Verify-AddAccessDenied "Access denied while listing Logs directory. Run this script from an elevated administrator PowerShell."
            } catch {
                Verify-WriteProblem "Unable to list Logs directory: $($_.Exception.Message)"
            }
            foreach ($entry in $logEntries) {
                $entryLabel = "'Logs\$($entry.Name)'"
                if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    Verify-WriteProblem "${entryLabel}: reparse point is not allowed"
                    continue
                }
                if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                    Verify-WriteProblem "${entryLabel}: unexpected subdirectory in Logs"
                    continue
                }
                Verify-TestAdminOnlyPath -LiteralPath $entry.FullName -Label $entryLabel -ExpectDirectory $false
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($DataDirPath)) {
        $dataFull = $null
        try {
            $dataFull = Verify-NormalizePath -Path $DataDirPath -Label 'DataDir'
        } catch {
            Verify-WriteProblem "Invalid DataDir: $($_.Exception.Message)"
        }
        if ($dataFull) {
            $dataKind = Verify-GetPathKind -LiteralPath $dataFull -Label 'DataDir'
            if ($dataKind -eq 'Missing' -or $dataKind -eq 'Denied' -or $dataKind -eq 'Error') {
                # Absent, or access/inspection failure was already recorded.
            } elseif ($dataKind -eq 'Reparse') {
                Verify-WriteProblem "data directory is a reparse point: $dataFull"
            } elseif ($dataKind -ne 'Directory') {
                Verify-WriteProblem "data directory path is not a directory: $dataFull"
            } else {
                $dataAclReadable = $false
                try {
                    $null = Get-Acl -LiteralPath $dataFull -ErrorAction Stop
                    $dataAclReadable = $true
                } catch [System.UnauthorizedAccessException] {
                    Verify-AddAccessDenied "Access denied while reading DataDir ACL ($dataFull). Run this script from an elevated administrator PowerShell."
                } catch {
                    Verify-WriteProblem "Unable to read DataDir ACL ($dataFull): $($_.Exception.Message)"
                }
                if ($dataAclReadable) {
                    foreach ($dataName in @('phone-keys.dat', 'phone-keys.entropy')) {
                        $dataTarget = [System.IO.Path]::Combine($dataFull, $dataName)
                        $dataTargetKind = Verify-GetPathKind -LiteralPath $dataTarget -Label "data file '$dataName'"
                        if ($dataTargetKind -eq 'Missing' -or $dataTargetKind -eq 'Denied' -or $dataTargetKind -eq 'Error') { continue }
                        Verify-TestAdminOnlyPath -LiteralPath $dataTarget -Label "data file '$dataName'" -ExpectDirectory $false
                    }
                }
            }
        }
    }

    try {
        Verify-TestTask -InstallFull $installFull
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while verifying scheduled task ${TaskName}. Run this script from an elevated administrator PowerShell."
    } catch {
        Verify-WriteProblem "Failed to verify scheduled task ${TaskName}: $($_.Exception.Message)"
    }
    try {
        Verify-TestProviderRegistry -InstallFull $installFull
    } catch [System.UnauthorizedAccessException] {
        Verify-AddAccessDenied "Access denied while verifying Provider registration. Run this script from an elevated administrator PowerShell."
    } catch {
        Verify-WriteProblem "Failed to verify Provider registration: $($_.Exception.Message)"
    }

    if ($script:Problems -gt 0) {
        Write-Host "Install ACL check FAILED ($($script:Problems) problem(s))." -ForegroundColor Red
        return 1
    }
    if ($script:AccessDenied) {
        Write-Host 'Install ACL check INCOMPLETE: some ACLs could not be read. Run this script from an elevated administrator PowerShell.' -ForegroundColor Yellow
        return 2
    }
    Write-Host 'Install ACL check passed: install directory, required files, config/log ACLs, scheduled task and Provider registration are verified.' -ForegroundColor Green
    return 0
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $exitCode = Invoke-VerifyInstallAcl
        exit $exitCode
    } catch [System.UnauthorizedAccessException] {
        Write-Host "Access denied while reading install ACLs: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host 'Run this script from an elevated administrator PowerShell.' -ForegroundColor Yellow
        exit 2
    } catch {
        Write-Host "Install ACL check FAILED: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}
