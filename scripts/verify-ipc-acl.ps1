param(
    [string]$Path = (Join-Path $env:ProgramData 'UnlockServer')
)
$ErrorActionPreference = 'Stop'

if (!(Test-Path -LiteralPath $Path)) {
    Write-Error "IPC directory not found: $Path (install local unlock first)"
    exit 2
}

$dangerous = [System.Security.AccessControl.FileSystemRights](
    'Write, Modify, FullControl, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')

function Test-BroadGroup($sid) {
    if ($null -eq $sid) { return $false }
    return $sid.IsWellKnown([System.Security.Principal.WellKnownSidType]::BuiltinUsersSid) -or
           $sid.IsWellKnown([System.Security.Principal.WellKnownSidType]::WorldSid) -or
           $sid.IsWellKnown([System.Security.Principal.WellKnownSidType]::AuthenticatedUserSid)
}

function Get-RuleSid($rule) {
    try { return $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) }
    catch { return $null }
}

$problems = 0
$hasSystem = $false
$usersCanCreate = $false

Write-Host "Directory: $Path"
$dirAcl = Get-Acl -LiteralPath $Path
foreach ($rule in $dirAcl.Access) {
    Write-Host ('  {0,-45} {1,-45} inherited={2}' -f $rule.IdentityReference, $rule.FileSystemRights, $rule.IsInherited)
    if ($rule.AccessControlType -ne 'Allow') { continue }
    $sid = Get-RuleSid $rule
    if ($null -eq $sid) { continue }

    if ($sid.IsWellKnown([System.Security.Principal.WellKnownSidType]::LocalSystemSid) -and
        (($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq
            [System.Security.AccessControl.FileSystemRights]::FullControl)) {
        $hasSystem = $true
    }

    if ((Test-BroadGroup $sid) -and
        (($rule.FileSystemRights -band $dangerous) -ne 0)) {
        Write-Host '  FAIL: broad group has write/delete rights on the directory' -ForegroundColor Red
        $problems++
    }

    if ((Test-BroadGroup $sid) -and
        (($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::CreateFiles) -ne 0)) {
        $usersCanCreate = $true
    }
}

if (!$hasSystem) {
    Write-Host '  FAIL: SYSTEM full control missing' -ForegroundColor Red
    $problems++
}
if (!$usersCanCreate) {
    Write-Host '  FAIL: users cannot create their own IPC files (service would be unable to write)' -ForegroundColor Red
    $problems++
}

Get-ChildItem -LiteralPath $Path -File -ErrorAction SilentlyContinue | ForEach-Object {
    $file = $_
    $acl = Get-Acl -LiteralPath $file.FullName
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        $sid = Get-RuleSid $rule
        if ((Test-BroadGroup $sid) -and (($rule.FileSystemRights -band $dangerous) -ne 0)) {
            Write-Host "  FAIL: $($file.Name) grants write access to a broad group" -ForegroundColor Red
            $problems++
        }
    }
}

if ($problems -gt 0) {
    Write-Host "IPC ACL check FAILED ($problems problem(s))." -ForegroundColor Red
    exit 1
}

Write-Host 'IPC ACL check passed: only SYSTEM/Administrators can modify existing files; users may only create new ones.' -ForegroundColor Green
exit 0
