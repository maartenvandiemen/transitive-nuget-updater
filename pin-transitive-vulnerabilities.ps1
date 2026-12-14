#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Pins vulnerable transitive NuGet packages, which Renovate cannot fix.

.DESCRIPTION
    For every repository in the Azure DevOps project, on its default branch:
      1. run `dotnet package update --vulnerable` on every SDK-style project
         that has vulnerable transitive packages; it promotes them to direct
         references at the lowest version without known vulnerabilities, and
         every new pin gets an XML comment with the advisory URLs it fixes, so
         it is easy to find and remove later
      2. push the result to the pin branch and open a pull request against the
         default branch, or update the one that is already open. Pull requests
         are never auto-completed.

    Empty and disabled repositories are skipped. Projects with only vulnerable
    direct packages are left to Renovate; in projects that are updated,
    vulnerable direct packages are upgraded too.

    NuGet normally uses the nuget.config files it finds from the project's
    folder up. With -NuGetConfig, every project uses that one file instead, for
    example when a repository keeps its nuget.config next to the solution
    rather than above the projects.

    Known limitation, reported as a pipeline warning (NU1605): the command picks
    the lowest safe version of every package separately. When a parent and its
    dependency are both vulnerable, the parent's fix can need a newer dependency
    than the dependency's own lowest fix (Azure.Identity 1.11.4 needs
    Microsoft.Identity.Client >= 4.61.3, whose lowest fix is 4.60.4). The
    command then fails and that project is left unchanged; pin the parent
    package by hand.

    Central Package Management (CPM) is supported with transitive pinning
    (CentralPackageTransitivePinningEnabled): the command adds a PackageVersion
    to Directory.Packages.props and a PackageReference to the project. Projects
    that use CPM without transitive pinning are skipped with a warning: there
    the command can lower a central version that other projects use, without
    any error.

    After an SDK upgrade, run the script once with -DryRun -LogLevel debug and
    check that it still pins: if NuGet stops reporting transitive
    vulnerabilities, the command silently changes nothing.

    Once merged, a pin is a normal PackageReference or PackageVersion, so
    Renovate's security-only run bumps it if that version ever becomes vulnerable.

    Requires PowerShell 7, the .NET 10 SDK or newer (`dotnet package update`),
    and the Azure CLI with the azure-devops extension.

.PARAMETER OrganizationUrl
    For example https://dev.azure.com/contoso. Defaults to the organization the
    pipeline runs in (SYSTEM_COLLECTIONURI).

.PARAMETER Project
    The Azure DevOps project whose repositories are scanned.

.PARAMETER IncludeRepository
    Repository names or wildcard patterns (*, ?) to process, like the
    include/exclude lists of Azure Pipelines triggers, for example
    'Contoso.Web.*'. Case-insensitive. Default: every repository.

.PARAMETER ExcludeRepository
    Repository names or wildcard patterns to skip, for example the repository
    this script lives in. Exclude wins over include.

.PARAMETER PinBranch
    The branch the pins are pushed to and the pull request is opened from.

.PARAMETER NuGetConfig
    Path to a nuget.config that every project uses instead of the
    repositories' own (sources and settings). Leave empty to use the
    repositories' own nuget.config files.

.PARAMETER DryRun
    Pin in the local clones and show what would change, but never push a branch
    or create or update a pull request ("DRY-RUN: Would create PR"), like
    RENOVATE_DRY_RUN=full.

.PARAMETER MinimumSeverity
    Only pin packages with at least one advisory of this severity or higher:
    low, moderate, high or critical. Default: high (high and critical).

.PARAMETER LogLevel
    'debug' also shows every command and its output plus the full diff;
    'info' shows a summary only.

.EXAMPLE
    $env:AZURE_DEVOPS_TOKEN = '<PAT>'
    ./pin-transitive-vulnerabilities.ps1 -OrganizationUrl https://dev.azure.com/contoso -Project MyProject -DryRun -LogLevel debug
#>
[CmdletBinding()]
param(
    [string] $OrganizationUrl = $env:SYSTEM_COLLECTIONURI,
    [Parameter(Mandatory)]
    [string] $Project,
    [string[]] $IncludeRepository = @('*'),
    [string[]] $ExcludeRepository = @(),
    [string] $PinBranch = 'renovate/transitive-security-pins',
    [string] $NuGetConfig,
    [switch] $DryRun,
    [ValidateSet('debug', 'info')]
    [string] $LogLevel = 'info',
    [ValidateSet('low', 'moderate', 'high', 'critical')]
    [string] $MinimumSeverity = 'high'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# `dotnet package update --vulnerable` only fixes what restore reports, and
# restore only audits transitive packages with NuGetAuditMode=all. That is the
# default from net10.0 only. MSBuild reads environment variables as properties,
# so this applies to every project without touching the repositories.
$env:NuGetAuditMode = 'all'
# NuGet only reports advisories of this severity or higher, so restore and
# `dotnet package update --vulnerable` ignore the rest. The script filters the
# list output on severity as well (see Get-VulnerableTransitivePackage).
$env:NuGetAuditLevel = $MinimumSeverity
$severityRank = @{ low = 1; moderate = 2; high = 3; critical = 4 }
# Projects with TreatWarningsAsErrors or WarningsAsErrors turn audit warnings
# (NU1900-NU1905) into errors, so the restore fails on exactly the packages this
# script should fix. MSBuild imports CustomAfterDirectoryBuildTargets last (MSBuild
# 17.8+), after the project file, Directory.Build.props/.targets,
# Directory.Packages.props and package .targets, so the file below wins over all
# of them. It only affects the restores of this script; the repositories are
# not changed.
$auditWarningsTargets = Join-Path ([IO.Path]::GetTempPath()) "pin-transitive-audit-warnings-$([guid]::NewGuid()).targets"
Set-Content -LiteralPath $auditWarningsTargets -Value @'
<Project>
  <PropertyGroup>
    <TreatWarningsAsErrors>false</TreatWarningsAsErrors>
    <WarningsAsErrors>$([System.Text.RegularExpressions.Regex]::Replace('$(WarningsAsErrors)', 'NU190[0-5]', ''))</WarningsAsErrors>
    <!-- MSBuild's own copies, filled from WarningsAsErrors before this file is imported. -->
    <MSBuildTreatWarningsAsErrors>false</MSBuildTreatWarningsAsErrors>
    <MSBuildWarningsAsErrors>$([System.Text.RegularExpressions.Regex]::Replace('$(MSBuildWarningsAsErrors)', 'NU190[0-5]', ''))</MSBuildWarningsAsErrors>
    <MSBuildWarningsNotAsErrors>$(MSBuildWarningsNotAsErrors);NU1900;NU1901;NU1902;NU1903;NU1904;NU1905</MSBuildWarningsNotAsErrors>
  </PropertyGroup>
</Project>
'@
$env:CustomAfterDirectoryBuildTargets = $auditWarningsTargets
# Only project files are needed: don't download Git LFS files (images, binaries).
$env:GIT_LFS_SKIP_SMUDGE = '1'

# Use one nuget.config for every project instead of the repositories' own.
# RestoreConfigFile is the MSBuild property behind `dotnet restore --configfile`;
# as an environment variable it applies to every restore the dotnet commands do.
if ("$NuGetConfig".Trim()) {
    if (-not (Test-Path -LiteralPath $NuGetConfig -PathType Leaf)) { throw "NuGet config '$NuGetConfig' not found." }
    $env:RestoreConfigFile = (Resolve-Path -LiteralPath $NuGetConfig).Path
    Write-Host "Using NuGet config $($env:RestoreConfigFile) instead of the repositories' own"
}

$PrTitle = 'fix(deps): pin vulnerable transitive NuGet packages'

if (-not $env:AZURE_DEVOPS_TOKEN) { throw 'AZURE_DEVOPS_TOKEN is not set (PAT scope: Code Read & Write).' }
if (-not $OrganizationUrl) { throw 'Pass -OrganizationUrl or run inside Azure Pipelines (SYSTEM_COLLECTIONURI).' }
$OrganizationUrl = $OrganizationUrl.TrimEnd('/')

# The Azure CLI reads the PAT from this variable.
$env:AZURE_DEVOPS_EXT_PAT = $env:AZURE_DEVOPS_TOKEN

# Git reads the auth header from the environment, so the PAT never shows up in
# a command line or in the debug log.
$basicAuth = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(":$($env:AZURE_DEVOPS_TOKEN)"))
$env:GIT_CONFIG_COUNT = '1'
$env:GIT_CONFIG_KEY_0 = 'http.extraHeader'
$env:GIT_CONFIG_VALUE_0 = "Authorization: Basic $basicAuth"

# Commit as the owner of the PAT, the same identity that pushes and opens the
# pull request. connectionData returns the user the token authenticates as.
$connection = Invoke-RestMethod -Uri "$OrganizationUrl/_apis/connectionData" -Headers @{ Authorization = "Basic $basicAuth" }
$CommitName = $connection.authenticatedUser.providerDisplayName
$CommitEmail = $connection.authenticatedUser.properties.Account.'$value'
if (-not $CommitEmail) { $CommitEmail = "$($connection.authenticatedUser.id)@users.noreply.dev.azure.com" }
Write-Host "Committing as $CommitName <$CommitEmail>"

# --- helpers -----------------------------------------------------------------

function Write-DebugLog([string] $Message) {
    if ($LogLevel -eq 'debug') { Write-Host "DEBUG: $Message" }
}

# Every warning marks the whole run as SucceededWithIssues (see the end).
$script:warningCount = 0
function Write-PipelineWarning([string] $Message) {
    Write-Host "##vso[task.logissue type=warning]$Message"
    $script:warningCount++
}

# Runs a native command and throws if it fails, with the error lines of its
# output in the message. With -Capture the standard output is returned;
# otherwise the output is only shown with log level debug.
function Invoke-Native {
    param(
        [Parameter(Mandatory)] [string] $Command,
        [string[]] $Arguments = @(),
        [switch] $Capture
    )
    Write-DebugLog "$Command $($Arguments -join ' ')"
    if ($Capture) {
        $output = & $Command @Arguments
        $text = $output
    }
    else {
        $text = & $Command @Arguments 2>&1 | ForEach-Object { "$_" }
        if ($LogLevel -eq 'debug') { $text | Out-Host }
    }
    if ($LASTEXITCODE -ne 0) {
        # `dotnet package list --format json` reports its errors as JSON 'problems'.
        $problems = try { @((($text -join "`n") | ConvertFrom-Json -ErrorAction Stop).problems.text | Where-Object { $_ }) } catch { @() }
        $errors = if ($problems) { @($problems | Select-Object -Unique -First 3) }
                  else { @($text | Where-Object { $_ -match '\berror\b' } | Select-Object -First 3) }
        # The full output, for anything the summary misses.
        Write-DebugLog "Output:`n$($text -join "`n")"
        $reason = if ($errors) { ": $($errors.Trim() -join ' ')" } else { '' }
        throw "'$Command $($Arguments[0])' exited with code $LASTEXITCODE$reason"
    }
    if ($Capture) { return $output }
}

# --- NuGet -----------------------------------------------------------------------

# Runs `dotnet package list` on a project and returns the parsed
# JSON. Since .NET 10 it restores itself when needed, so no separate restore is
# required.
function Get-PackageReport([string] $Target, [string[]] $Option = @()) {
    try {
        $json = Invoke-Native dotnet -Capture -Arguments (@('package', 'list', '--project', $Target, '--format', 'json') + $Option)
    }
    catch {
        if ("$_" -notmatch 'Restore failed') { throw }
        # `dotnet package list` hides why the restore failed; a restore shows it.
        $restore = & dotnet restore $Target --verbosity minimal 2>&1 | ForEach-Object { "$_" }
        $reasons = @($restore | Where-Object { $_ -match '\berror\b' } |
            ForEach-Object { $_ -replace '^.*?:\s*error\s+', '' -replace '\s*\[[^\]]*\]\s*$', '' } |
            Select-Object -Unique -First 3)
        Write-DebugLog "Restore output:`n$($restore -join "`n")"
        if (-not $reasons) { throw }
        throw "restore failed: $($reasons -join ' | ')"
    }
    ($json -join "`n") | ConvertFrom-Json
}

# With log level debug: shows which nuget.config files and feeds the last
# restore of a project used. NuGet records them in the obj folder, also when
# the restore failed.
function Write-RestoreSetting([string] $ProjectFile) {
    if ($LogLevel -ne 'debug') { return }
    $obj = Join-Path (Split-Path -Parent $ProjectFile) 'obj'
    $assets = Join-Path $obj 'project.assets.json'
    $dgspec = Join-Path $obj "$(Split-Path -Leaf $ProjectFile).nuget.dgspec.json"
    $restore = $null
    if (Test-Path -LiteralPath $assets) {
        $restore = (Get-Content -Raw -LiteralPath $assets | ConvertFrom-Json).project.restore
    }
    elseif (Test-Path -LiteralPath $dgspec) {
        $fullPath = (Resolve-Path -LiteralPath $ProjectFile).Path
        $restore = (Get-Content -Raw -LiteralPath $dgspec | ConvertFrom-Json).projects.PSObject.Properties.Value.restore |
            Where-Object { $_.projectPath -eq $fullPath } | Select-Object -First 1
    }
    if (-not $restore) {
        Write-DebugLog "${ProjectFile}: no restore information found in $obj"
        return
    }
    Write-DebugLog "${ProjectFile}: NuGet config files used: $(@($restore.configFilePaths) -join ', ')"
    Write-DebugLog "${ProjectFile}: feeds used: $(@($restore.sources.PSObject.Properties.Name) -join ', ')"
}

# Path relative to the repository root, for messages.
function Get-RelativePath([string] $Path) {
    [IO.Path]::GetRelativePath((Get-Location).Path, $Path)
}

# Returns the vulnerable transitive packages of a project as objects
# with 'Project', 'Id', 'Version' and 'Advisories' (advisory URLs), one per
# project and package.
function Get-VulnerableTransitivePackage([string] $Target) {
    $report = Get-PackageReport $Target @('--vulnerable', '--include-transitive')
    foreach ($project in @($report.projects)) {
        # Member enumeration flattens frameworks -> transitivePackages and skips
        # frameworks without vulnerable transitive packages.
        $project.frameworks.transitivePackages |
            Where-Object { $_ } |
            Sort-Object -Property id -Unique |
            ForEach-Object {
                # Only advisories at or above -MinimumSeverity count.
                $relevant = @($_.vulnerabilities | Where-Object {
                    $severityRank["$($_.severity)".ToLowerInvariant()] -ge $severityRank[$MinimumSeverity]
                })
                if ($relevant) {
                    [pscustomobject]@{
                        Project    = $project.path
                        Id         = $_.id
                        Version    = $_.resolvedVersion
                        Advisories = @($relevant.advisoryurl | Where-Object { $_ })
                    }
                }
            }
    }
}

# Returns all packages of a project, direct and transitive, as a
# hashtable from "<project path>|<package ID>" to resolved version. PowerShell
# hashtables are case-insensitive, like NuGet package IDs.
function Get-ResolvedPackageVersion([string] $Target) {
    $versions = @{}
    foreach ($project in @((Get-PackageReport $Target @('--include-transitive')).projects)) {
        foreach ($package in @($project.frameworks.topLevelPackages) + @($project.frameworks.transitivePackages)) {
            if ($package) { $versions["$($project.path)|$($package.id)"] = $package.resolvedVersion }
        }
    }
    $versions
}

# How a project manages package versions: Central Package Management (CPM) and
# transitive pinning. Evaluated by MSBuild, so it also works when CPM is
# switched on in Directory.Build.props.
function Get-PackageManagement([string] $ProjectFile) {
    $json = Invoke-Native dotnet -Capture -Arguments @(
        'msbuild', $ProjectFile,
        '-getProperty:ManagePackageVersionsCentrally',
        '-getProperty:CentralPackageTransitivePinningEnabled')
    $properties = (($json -join "`n") | ConvertFrom-Json).Properties
    $usesCpm = $properties.ManagePackageVersionsCentrally -eq 'true'
    [pscustomobject]@{
        UsesCpm           = $usesCpm
        TransitivePinning = $usesCpm -and $properties.CentralPackageTransitivePinningEnabled -eq 'true'
    }
}

# The projects in a repository.
function Get-PinTarget {
    @(Invoke-Native git -Capture -Arguments @('ls-files', '*.csproj', '*.fsproj', '*.vbproj'))
}

# Where a package comes from, read from the restore graph in
# obj/project.assets.json: Parents are the packages (or projects) that depend
# on it directly, TopLevel the project's own references that bring it in.
# Works after pinning too: the graph still records who needs the package.
function Get-PackageOrigin([string] $ProjectFile, [string] $Id) {
    $parents = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $topLevel = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $assetsFile = Join-Path (Split-Path -Parent $ProjectFile) 'obj/project.assets.json'
    if (Test-Path -LiteralPath $assetsFile) {
        $assets = Get-Content -Raw -LiteralPath $assetsFile | ConvertFrom-Json -AsHashtable
        # Skip runtime-specific graphs ("net10.0/linux-x64"): same dependencies.
        foreach ($framework in @($assets.targets.Keys | Where-Object { $_ -notlike '*/*' })) {
            $dependencies = @{}
            foreach ($library in $assets.targets[$framework].GetEnumerator()) {
                $name = ($library.Key -split '/')[0]
                $dependencies[$name] = @(if ($library.Value.dependencies) { $library.Value.dependencies.Keys })
                if ($dependencies[$name] -contains $Id) { [void]$parents.Add($name) }
            }
            # Direct references, e.g. "Azure.Identity >= 1.21.0".
            foreach ($root in @($assets.projectFileDependencyGroups[$framework] | ForEach-Object { ($_ -split '\s+')[0] })) {
                if ($root -eq $Id) { continue }
                $seen = @{}
                $stack = [System.Collections.Generic.Stack[string]]::new()
                $stack.Push($root)
                while ($stack.Count -gt 0) {
                    $current = $stack.Pop()
                    if ($seen.ContainsKey($current)) { continue }
                    $seen[$current] = $true
                    if ($dependencies[$current] -contains $Id) { [void]$topLevel.Add($root); break }
                    foreach ($dependency in $dependencies[$current]) { $stack.Push($dependency) }
                }
            }
        }
    }
    [pscustomobject]@{ Parents = @($parents | Sort-Object); TopLevel = @($topLevel | Sort-Object) }
}

# "required by A, B (via C)" for one or more pins of the same package.
function Get-OriginText([object[]] $Pins) {
    $parents = @($Pins.Parents | Where-Object { $_ } | Sort-Object -Unique)
    $topLevel = @($Pins.TopLevel | Where-Object { $_ -and $_ -notin $parents } | Sort-Object -Unique)
    if (-not $parents) { return '' }
    $text = "required by $($parents -join ', ')"
    if ($topLevel) { $text += " (via $($topLevel -join ', '))" }
    $text
}

# --- per project ---------------------------------------------------------------

# Pins the vulnerable transitive packages of one project (see the description
# at the top). Returns Pins (Project, Id, From, To) and Problems
# (text): what was pinned, and what could not be fixed.
function Invoke-TransitivePin {
    param(
        [Parameter(Mandatory)] [string] $Target
    )
    $pins = [System.Collections.Generic.List[object]]::new()
    $problems = [System.Collections.Generic.List[string]]::new()
    $result = [pscustomobject]@{ Pins = $pins; Problems = $problems }

    $vulnerable = @(Get-VulnerableTransitivePackage $Target)
    if ($vulnerable.Count -eq 0) { return $result }

    foreach ($package in $vulnerable) {
        Write-Host "$(Get-RelativePath $package.Project): $($package.Id) $($package.Version) is vulnerable (transitive)"
    }

    foreach ($projectPath in @($vulnerable.Project | Sort-Object -Unique)) {
        $management = Get-PackageManagement $projectPath
        if ($management.UsesCpm -and -not $management.TransitivePinning) {
            # Without transitive pinning, the command can lower a central version
            # that other projects use, without any error.
            $problems.Add("$(Get-RelativePath $projectPath) uses Central Package Management without transitive pinning, so $Target is skipped. Set CentralPackageTransitivePinningEnabled to true in Directory.Packages.props and the next run pins it too, or pin the vulnerable packages by hand.")
            return $result
        }
    }

    # Files already changed by earlier projects in this repository, so a failure
    # below only undoes this project's changes. Git covers every file the
    # command may touch: project files and Directory.Packages.props.
    $changedBefore = @(git diff --name-only)
    try {
        Invoke-Native dotnet @('package', 'update', '--vulnerable', '--project', $Target)
    }
    catch {
        $changedNow = @(git diff --name-only | Where-Object { $_ -notin $changedBefore })
        if ($changedNow.Count -gt 0) { git checkout -- @changedNow }
        if ("$_" -match 'NU1605') {
            $problems.Add("NU1605 package downgrade, nothing changed in $Target. dotnet package update picks the lowest safe version of every package separately, and one of them is lower than another update needs. Pin the parent package by hand. Details: $_")
        }
        else {
            $problems.Add("dotnet package update failed, nothing changed in ${Target}: $_")
        }
        return $result
    }

    $resolved = Get-ResolvedPackageVersion $Target
    $stillVulnerable = @(Get-VulnerableTransitivePackage $Target | ForEach-Object { "$($_.Project)|$($_.Id)" })
    foreach ($package in $vulnerable) {
        $key = "$($package.Project)|$($package.Id)"
        $project = Get-RelativePath $package.Project
        if ($key -in $stillVulnerable) {
            $problems.Add("${project}: $($package.Id) $($resolved[$key]) is still vulnerable (no fixed version yet?)")
        }
        else {
            # A package can also be fixed by leaving the graph, when another
            # update brings in a parent that no longer needs it.
            $now = if ($resolved.ContainsKey($key)) { $resolved[$key] } else { 'no longer used' }
            Write-Host "  ${project}: pinned $($package.Id) -> $now"
            $origin = Get-PackageOrigin $package.Project $package.Id
            $pins.Add([pscustomobject]@{
                Project = $project; Id = $package.Id; From = $package.Version; To = $now
                Advisories = $package.Advisories; Parents = $origin.Parents; TopLevel = $origin.TopLevel
            })
        }
    }
    $result
}

# --- advisory comments -----------------------------------------------------------

# The advisory URLs (GitHub Advisory Database) that NuGet reported for these pins.
function Get-AdvisoryText([object[]] $Pins) {
    @($Pins.Advisories | Where-Object { $_ } | Sort-Object -Unique) -join ', '
}

# Puts an XML comment with the fixed advisories above every pin that this run
# added: the PackageReference with a version, or with CPM the PackageVersion in
# Directory.Packages.props. dotnet has no command for comments, so this is the
# one text edit in the script; encoding, BOM and line endings are kept.
function Add-PinComment([object[]] $Pins) {
    $groups = @($Pins | Where-Object { $_.To -ne 'no longer used' } | Group-Object -Property Id)
    if (-not $groups) { return }
    foreach ($file in @(git diff --name-only)) {
        $old = @(git show "HEAD:$file" 2>$null)
        $text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($file))
        $newline = if ($text -match "`r`n") { "`r`n" } else { "`n" }
        $lines = [System.Collections.Generic.List[string]]::new([string[]]($text -split "\r?\n"))
        $changed = $false
        foreach ($group in $groups) {
            $include = 'Include\s*=\s*"' + [regex]::Escape($group.Name) + '"'
            # Already referenced before this run: an upgrade, not a new pin.
            if ($old | Where-Object { $_ -match $include }) { continue }
            $advisories = Get-AdvisoryText $group.Group
            $from = @($group.Group.From | Sort-Object -Unique) -join ', '
            $origin = Get-OriginText $group.Group
            $comment = "Security pin: $advisories. Transitive $($group.Name) $from was vulnerable" +
                $(if ($origin) { ", $origin. Remove once these bring in a safe version." } else { '. Remove once a parent package brings in a safe version.' })
            $comment = $comment -replace '--+', '-'   # '--' is not allowed in XML comments
            for ($i = $lines.Count - 1; $i -ge 0; $i--) {
                if ($lines[$i] -notmatch "<Package(Reference|Version)\b[^>]*$include[^>]*\bVersion\s*=") { continue }
                if ($i -gt 0 -and $lines[$i - 1] -match 'Security pin') { continue }
                $indent = [regex]::Match($lines[$i], '^\s*').Value
                $lines.Insert($i, "$indent<!-- $comment -->")
                $changed = $true
            }
        }
        if ($changed) {
            [IO.File]::WriteAllBytes($file, [Text.Encoding]::UTF8.GetBytes(($lines -join $newline)))
        }
    }
}

# --- per repository ------------------------------------------------------------

function Update-Repository([string] $Name, [string] $Url, [string] $BaseBranch, [string] $WorkDirectory) {
    $warningsBefore = $script:warningCount
    Write-Host "Default branch: $BaseBranch"
    $clone = Join-Path $WorkDirectory $Name
    Invoke-Native git @('clone', '--quiet', '--depth', '1', '--branch', $BaseBranch, $Url, $clone)
    if ($LogLevel -eq 'debug') {
        $bytes = (Get-ChildItem -LiteralPath $clone -Recurse -File -Force | Measure-Object -Property Length -Sum).Sum
        Write-DebugLog "Clone size: $([math]::Round($bytes / 1MB)) MB"
    }
    Push-Location $clone
    try {
        $pins = [System.Collections.Generic.List[string]]::new()
        $pinObjects = [System.Collections.Generic.List[object]]::new()

        # Pinning only changes the local clone, so it also runs in a dry run:
        # that way the log shows the exact versions the PR would contain.
        foreach ($target in (Get-PinTarget)) {
            try {
                $result = Invoke-TransitivePin -Target $target
            }
            catch {
                Write-PipelineWarning "${Name}: could not process $target, skipped ($_)"
                continue
            }
            finally {
                Write-RestoreSetting $target
            }
            foreach ($pin in $result.Pins) {
                $pinObjects.Add($pin)
                $details = @((Get-OriginText @($pin)), (Get-AdvisoryText @($pin)) | Where-Object { $_ }) -join '; '
                $pins.Add(('- `{0}` {1} → {2} in `{3}`{4}' -f $pin.Id, $pin.From, $pin.To, $pin.Project,
                    $(if ($details) { " ($details)" } else { '' })))
            }
            foreach ($problem in $result.Problems) {
                Write-PipelineWarning "${Name}: $problem"
            }
        }

        Add-PinComment $pinObjects
        $hasChanges = $pins.Count -gt 0 -and (git status --porcelain --untracked-files=no)

        # Read-only lookups, also done in a dry run. The script always pushes one
        # commit with the PR title as message; another tip commit means someone
        # changed the branch by hand.
        $openPr = "$(Invoke-Native az -Capture -Arguments @(
            'repos', 'pr', 'list', '--org', $OrganizationUrl, '--project', $Project, '--repository', $Name,
            '--source-branch', $PinBranch, '--target-branch', $BaseBranch, '--status', 'active',
            '--query', '[0].pullRequestId', '--output', 'tsv'))".Trim()
        $manualChanges = $false
        if ($openPr) {
            Invoke-Native git @('fetch', '--quiet', '--depth', '1', 'origin', $PinBranch)
            $tipSubject = "$(git log -1 --format=%s FETCH_HEAD)".Trim()
            $manualChanges = $tipSubject -ne $PrTitle
        }

        if (-not $hasChanges) {
            Write-Host 'Nothing to pin.'
            if (-not $openPr) { return }
            if ($manualChanges) {
                Write-PipelineWarning "${Name}: PR #$openPr is still open, but nothing needs pinning anymore. It has manual changes, so it is left alone; close it by hand if it is no longer needed."
            }
            elseif ($script:warningCount -gt $warningsBefore) {
                # A skipped project may still need its pins; don't close on partial results.
                Write-PipelineWarning "${Name}: PR #$openPr is still open; not closed because some projects were skipped above."
            }
            elseif ($DryRun) {
                Write-Host "DRY-RUN: Would abandon PR #$openPr (nothing needs pinning anymore)"
            }
            else {
                Invoke-Native az @('repos', 'pr', 'update', '--org', $OrganizationUrl, '--id', $openPr, '--status', 'abandoned')
                Write-Host "PR #$openPr abandoned: nothing needs pinning anymore."
            }
            return
        }

        if ($manualChanges) {
            Write-PipelineWarning "${Name}: PR #$openPr has manual commits on $PinBranch; not overwritten. Merge or close it, and the next run starts fresh."
            return
        }

        # Same content as the open PR (tracked files only): nothing to push.
        if ($openPr) {
            git diff --quiet FETCH_HEAD -- .
            if ($LASTEXITCODE -eq 0) {
                Write-Host "PR #$openPr is up to date."
                return
            }
        }

        if ($DryRun) {
            if ($LogLevel -eq 'debug') { git --no-pager diff | Out-Host } else { git --no-pager diff --stat | Out-Host }
            if ($openPr) {
                Write-Host "DRY-RUN: Would update PR #$openPr (force-push $PinBranch)"
            }
            else {
                Write-Host "DRY-RUN: Would create PR `"$PrTitle`" ($PinBranch -> $BaseBranch)"
            }
            $pins | ForEach-Object { Write-Host $_ }
            return
        }

        Invoke-Native git @('checkout', '--quiet', '-B', $PinBranch)
        Invoke-Native git @('-c', "user.name=$CommitName", '-c', "user.email=$CommitEmail",
            'commit', '--quiet', '--all', '--message', $PrTitle)
        Invoke-Native git @('push', '--quiet', '--force', 'origin', $PinBranch)

        $description = @(
            'Vulnerable transitive packages pinned with `dotnet package update --vulnerable`, at the lowest version without known vulnerabilities:'
            $pins
            'Vulnerable direct packages of these projects are upgraded as well; Renovate may propose the same change.'
            'Remove a pin once the parent package brings in a safe version (`dotnet nuget why <package>`).'
            'This branch is rewritten by the weekly run. To change it by hand, add a commit: the run then leaves this PR alone.'
        )

        if ($openPr) {
            # The force-push replaced the pins, so the description is replaced too.
            Invoke-Native az (@(
                'repos', 'pr', 'update', '--org', $OrganizationUrl, '--id', $openPr,
                '--description') + $description)
            Write-Host "Existing PR #$openPr updated."
            return
        }

        Invoke-Native az (@(
            'repos', 'pr', 'create', '--org', $OrganizationUrl, '--project', $Project, '--repository', $Name,
            '--source-branch', $PinBranch, '--target-branch', $BaseBranch,
            '--title', $PrTitle, '--description') + $description)
        Write-Host 'PR created.'
    }
    finally {
        Pop-Location
        # Clones (with their restored obj folders) add up over many repositories.
        Remove-Item -LiteralPath $clone -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Limit-NuGetCache([long] $MinimumFreeBytes = 5GB) {
    # Every repository restores its packages into the shared NuGet cache. Keep the
    # cache while it saves downloads, clear it when the disk runs low. The cache
    # folder doesn't change during a run, so dotnet is asked only once.
    if (-not $script:nuGetCacheDrive) {
        $cache = (Invoke-Native dotnet -Capture -Arguments @('nuget', 'locals', 'global-packages', '--list')) -replace '^global-packages:\s*', ''
        $script:nuGetCacheDrive = [IO.Path]::GetPathRoot("$cache".Trim())
    }
    $drive = [IO.DriveInfo]::new($script:nuGetCacheDrive)
    Write-DebugLog "Free disk space: $([math]::Round($drive.AvailableFreeSpace / 1GB, 1)) GB"
    if ($drive.AvailableFreeSpace -lt $MinimumFreeBytes) {
        Write-Host 'Low on disk space, clearing the NuGet caches.'
        Invoke-Native dotnet @('nuget', 'locals', 'all', '--clear')
    }
}

# --- main ------------------------------------------------------------------------

if ($DryRun) { Write-Host 'DRY-RUN: no branches will be pushed and no PRs created or updated.' }

$workDirectory = Join-Path ([IO.Path]::GetTempPath()) "pin-transitive-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $workDirectory | Out-Null

$repositories = Invoke-Native az -Capture -Arguments @(
    'repos', 'list', '--org', $OrganizationUrl, '--project', $Project,
    '--query', '[?isDisabled!=`true`].{name: name, url: remoteUrl, defaultBranch: defaultBranch}',
    '--output', 'json') |
    ConvertFrom-Json

# Blank patterns (an empty pipeline list arrives as '') are ignored; without
# include patterns every repository is included.
function Get-Pattern([string[]] $Value) { @($Value | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
function Test-Match([string] $Name, [string[]] $Pattern) { [bool]@($Pattern | Where-Object { $Name -like $_ }).Count }
$includePatterns = Get-Pattern $IncludeRepository
if (-not $includePatterns) { $includePatterns = @('*') }
$excludePatterns = Get-Pattern $ExcludeRepository

# A pattern that matches nothing is usually a typo.
foreach ($pattern in $includePatterns + $excludePatterns) {
    if (-not ($repositories.name | Where-Object { $_ -like $pattern })) {
        Write-PipelineWarning "Pattern '$pattern' matches no repository in project $Project"
    }
}

$selected = @($repositories | Where-Object {
    (Test-Match $_.name $includePatterns) -and -not (Test-Match $_.name $excludePatterns)
})
Write-Host "Include: $($includePatterns -join ', ')  Exclude: $($excludePatterns -join ', ')"
Write-Host "Processing $($selected.Count) of $(@($repositories).Count) repositories: $($selected.name -join ', ')"

foreach ($repo in $selected) {

    Write-Host "##[group]$($repo.name)"
    try {
        if (-not $repo.defaultBranch) {
            # An empty repository has no commits and therefore no default branch.
            Write-Host 'Empty repository, skipping.'
        }
        else {
            Limit-NuGetCache
            # Azure DevOps returns the full ref, e.g. refs/heads/main.
            $defaultBranch = $repo.defaultBranch -replace '^refs/heads/', ''
            Update-Repository -Name $repo.name -Url $repo.url `
                -BaseBranch $defaultBranch -WorkDirectory $workDirectory
        }
    }
    catch {
        Write-PipelineWarning "$($repo.name): failed ($_)"
    }
    Write-Host '##[endgroup]'
}

Remove-Item -LiteralPath $workDirectory, $auditWarningsTargets -Recurse -Force -ErrorAction SilentlyContinue

if ($script:warningCount -gt 0) {
    Write-Host '##vso[task.complete result=SucceededWithIssues;]See the warnings: some projects or repositories were skipped'
}

# A failed native command (such as a restore of a skipped project) leaves
# $LASTEXITCODE at 1, which the pipeline task would report as a failed step.
# Problems are reported above, as warnings and SucceededWithIssues.
exit 0
