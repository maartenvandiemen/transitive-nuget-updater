#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Pins vulnerable transitive NuGet packages, which Renovate cannot fix.

.DESCRIPTION
    For every repository in the Azure DevOps project, on its default branch:
      1. run `dotnet package update --vulnerable` on every SDK-style project
         that has vulnerable transitive packages; it promotes them to direct
         references at the lowest version without known vulnerabilities
      2. push the result to the pin branch and open a pull request against the
         default branch, or update the one that is already open. Pull requests
         are never auto-completed.

    Empty and disabled repositories are skipped. Projects with only vulnerable
    direct packages are left to Renovate; in projects that are updated,
    vulnerable direct packages are upgraded too.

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

.PARAMETER ExcludeRepository
    Names of repositories to skip, for example the one this script lives in.

.PARAMETER PinBranch
    The branch the pins are pushed to and the pull request is opened from.

.PARAMETER DryRun
    Pin in the local clones and show what would change, but never push a branch
    or create or update a pull request ("DRY-RUN: Would create PR"), like
    RENOVATE_DRY_RUN=full.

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
    [string[]] $ExcludeRepository = @(),
    [string] $PinBranch = 'renovate/transitive-security-pins',
    [switch] $DryRun,
    [ValidateSet('debug', 'info')]
    [string] $LogLevel = 'info'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# `dotnet package update --vulnerable` only fixes what restore reports, and
# restore only audits transitive packages with NuGetAuditMode=all. That is the
# default from net10.0 only. MSBuild reads environment variables as properties,
# so this applies to every project without touching the repositories.
$env:NuGetAuditMode = 'all'

$PrTitle = 'fix(deps): pin vulnerable transitive NuGet packages'

if (-not $env:AZURE_DEVOPS_TOKEN) { throw 'AZURE_DEVOPS_TOKEN is not set (PAT: Code R/W, Pull Request R/W, Packaging R).' }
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

function Write-PipelineWarning([string] $Message) {
    Write-Host "##vso[task.logissue type=warning]$Message"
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
        $errors = @($text | Where-Object { $_ -match '\berror\b' } | Select-Object -First 3)
        $reason = if ($errors) { ": $($errors.Trim() -join ' ')" } else { '' }
        throw "'$Command $($Arguments[0])' exited with code $LASTEXITCODE$reason"
    }
    if ($Capture) { return $output }
}

# --- NuGet -----------------------------------------------------------------------

# Runs `dotnet list package` on a restored project and returns the parsed JSON.
function Get-PackageReport([string] $ProjectFile, [string[]] $Option = @()) {
    $json = Invoke-Native dotnet -Capture -Arguments (@('list', $ProjectFile, 'package', '--format', 'json') + $Option)
    ($json -join "`n") | ConvertFrom-Json
}

# Returns the vulnerable transitive packages of a restored project as objects
# with 'id' and 'resolvedVersion'.
function Get-VulnerableTransitivePackage([string] $ProjectFile) {
    $report = Get-PackageReport $ProjectFile @('--vulnerable', '--include-transitive')
    # Member enumeration flattens projects -> frameworks -> transitivePackages
    # and skips frameworks without vulnerable transitive packages.
    $report.projects.frameworks.transitivePackages |
        Where-Object { $_ } |
        Sort-Object -Property id, resolvedVersion -Unique
}

# Returns all packages of a restored project, direct and transitive, as a
# hashtable from package ID to resolved version. PowerShell hashtables are
# case-insensitive, like NuGet package IDs.
function Get-ResolvedPackageVersion([string] $ProjectFile) {
    $frameworks = (Get-PackageReport $ProjectFile @('--include-transitive')).projects.frameworks
    $versions = @{}
    foreach ($package in @($frameworks.topLevelPackages) + @($frameworks.transitivePackages)) {
        if ($package) { $versions[$package.id] = $package.resolvedVersion }
    }
    $versions
}

# How the project manages package versions: Central Package Management (CPM),
# transitive pinning, and the Directory.Packages.props in use. Evaluated by
# MSBuild, so it also works when CPM is switched on in Directory.Build.props.
function Get-PackageManagement([string] $ProjectFile) {
    $json = Invoke-Native dotnet -Capture -Arguments @(
        'msbuild', $ProjectFile,
        '-getProperty:ManagePackageVersionsCentrally',
        '-getProperty:CentralPackageTransitivePinningEnabled',
        '-getProperty:DirectoryPackagesPropsPath')
    $properties = (($json -join "`n") | ConvertFrom-Json).Properties
    $usesCpm = $properties.ManagePackageVersionsCentrally -eq 'true'
    [pscustomobject]@{
        UsesCpm           = $usesCpm
        TransitivePinning = $usesCpm -and $properties.CentralPackageTransitivePinningEnabled -eq 'true'
        PackagesProps     = if ($usesCpm) { $properties.DirectoryPackagesPropsPath } else { $null }
    }
}

# --- per project ---------------------------------------------------------------

# Pins the vulnerable transitive packages of one project (see the description at
# the top). Returns Pins (Id, From, To) and Problems (text): what was pinned, and
# what could not be fixed.
function Invoke-TransitivePin {
    param(
        [Parameter(Mandatory)] [string] $ProjectFile
    )
    $pins = [System.Collections.Generic.List[object]]::new()
    $problems = [System.Collections.Generic.List[string]]::new()
    $result = [pscustomobject]@{ Pins = $pins; Problems = $problems }

    Invoke-Native dotnet @('restore', $ProjectFile)
    $vulnerable = @(Get-VulnerableTransitivePackage $ProjectFile)
    if ($vulnerable.Count -eq 0) { return $result }

    foreach ($package in $vulnerable) {
        Write-Host "${ProjectFile}: $($package.id) $($package.resolvedVersion) is vulnerable (transitive)"
    }

    $management = Get-PackageManagement $ProjectFile
    if ($management.UsesCpm -and -not $management.TransitivePinning) {
        # Without transitive pinning, the command can lower a central version
        # that other projects use, without any error.
        $problems.Add('uses Central Package Management without transitive pinning, skipped. Set CentralPackageTransitivePinningEnabled to true in Directory.Packages.props and the next run pins this project too, or pin the vulnerable packages by hand.')
        return $result
    }

    # The command changes nothing when it fails, but keep a copy to be sure. With
    # CPM it writes to Directory.Packages.props as well.
    $saved = @{}
    foreach ($file in @($ProjectFile, $management.PackagesProps)) {
        if ($file -and (Test-Path -LiteralPath $file)) {
            $path = (Resolve-Path -LiteralPath $file).Path
            $saved[$path] = [IO.File]::ReadAllBytes($path)
        }
    }
    try {
        Invoke-Native dotnet @('package', 'update', '--vulnerable', '--project', $ProjectFile)
        Invoke-Native dotnet @('restore', $ProjectFile)
    }
    catch {
        foreach ($path in $saved.Keys) { [IO.File]::WriteAllBytes($path, $saved[$path]) }
        if ("$_" -match 'NU1605') {
            $problems.Add("NU1605 package downgrade, nothing changed. dotnet package update picks the lowest safe version of every package separately, and one of them is lower than another update needs. Pin the parent package by hand. Details: $_")
        }
        else {
            $problems.Add("dotnet package update failed, nothing changed: $_")
        }
        return $result
    }

    $resolved = Get-ResolvedPackageVersion $ProjectFile
    $stillVulnerable = @(Get-VulnerableTransitivePackage $ProjectFile | ForEach-Object id)
    foreach ($package in $vulnerable) {
        if ($package.id -in $stillVulnerable) {
            $problems.Add("$($package.id) $($resolved[$package.id]) is still vulnerable (no fixed version yet?)")
        }
        else {
            # A package can also be fixed by leaving the graph, when another
            # update brings in a parent that no longer needs it.
            $now = if ($resolved.ContainsKey($package.id)) { $resolved[$package.id] } else { 'no longer used' }
            Write-Host "  pinned $($package.id) -> $now"
            $pins.Add([pscustomobject]@{ Id = $package.id; From = $package.resolvedVersion; To = $now })
        }
    }
    $result
}

# --- per repository ------------------------------------------------------------

function Update-Repository([string] $Name, [string] $Url, [string] $BaseBranch, [string] $WorkDirectory) {
    Write-Host "Default branch: $BaseBranch"
    $clone = Join-Path $WorkDirectory $Name
    Invoke-Native git @('clone', '--quiet', '--depth', '1', '--branch', $BaseBranch, $Url, $clone)
    Push-Location $clone
    try {
        $pins = [System.Collections.Generic.List[string]]::new()
        $projectFiles = Invoke-Native git -Capture -Arguments @('ls-files', '*.csproj', '*.fsproj', '*.vbproj')

        # Pinning only changes the local clone, so it also runs in a dry run:
        # that way the log shows the exact versions the PR would contain.
        foreach ($projectFile in $projectFiles) {
            try {
                $result = Invoke-TransitivePin -ProjectFile $projectFile
            }
            catch {
                Write-PipelineWarning "${Name}: could not process $projectFile, skipped ($_)"
                continue
            }
            foreach ($pin in $result.Pins) {
                $pins.Add(('- `{0}` {1} → {2} in `{3}`' -f $pin.Id, $pin.From, $pin.To, $projectFile))
            }
            foreach ($problem in $result.Problems) {
                Write-PipelineWarning "${Name}: ${projectFile}: $problem"
            }
        }

        # Only tracked files count: restore creates untracked obj/ folders.
        if ($pins.Count -eq 0 -or -not (git status --porcelain --untracked-files=no)) {
            Write-Host 'Nothing to pin.'
            return
        }

        # Read-only lookup, also done in a dry run to report create vs. update.
        $openPr = Invoke-Native az -Capture -Arguments @(
            'repos', 'pr', 'list', '--org', $OrganizationUrl, '--project', $Project, '--repository', $Name,
            '--source-branch', $PinBranch, '--target-branch', $BaseBranch, '--status', 'active',
            '--query', '[0].pullRequestId', '--output', 'tsv')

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

        if ($openPr) {
            Write-Host "Existing PR #$openPr updated."
            return
        }

        $description = @(
            'Vulnerable transitive packages pinned with `dotnet package update --vulnerable`, at the lowest version without known vulnerabilities:'
            $pins
            'Vulnerable direct packages of these projects are upgraded as well; Renovate may propose the same change.'
            'Remove a pin once the parent package brings in a safe version (`dotnet nuget why <package>`).'
        )
        Invoke-Native az (@(
            'repos', 'pr', 'create', '--org', $OrganizationUrl, '--project', $Project, '--repository', $Name,
            '--source-branch', $PinBranch, '--target-branch', $BaseBranch,
            '--title', $PrTitle, '--description') + $description)
        Write-Host 'PR created.'
    }
    finally {
        Pop-Location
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

$failed = $false
foreach ($repository in $repositories) {
    if ($repository.name -in $ExcludeRepository) { continue }

    Write-Host "##[group]$($repository.name)"
    try {
        if (-not $repository.defaultBranch) {
            # An empty repository has no commits and therefore no default branch.
            Write-Host 'Empty repository, skipping.'
        }
        else {
            # Azure DevOps returns the full ref, e.g. refs/heads/main.
            $defaultBranch = $repository.defaultBranch -replace '^refs/heads/', ''
            Update-Repository -Name $repository.name -Url $repository.url `
                -BaseBranch $defaultBranch -WorkDirectory $workDirectory
        }
    }
    catch {
        Write-PipelineWarning "$($repository.name): failed ($_)"
        $failed = $true
    }
    Write-Host '##[endgroup]'
}

if ($failed) {
    Write-Host '##vso[task.complete result=SucceededWithIssues;]Some repositories failed'
}
