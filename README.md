# Pin vulnerable transitive NuGet packages
 
Renovate's security updates only cover packages you reference directly. A vulnerable
package that comes in through another package (a *transitive* dependency) is never
fixed. This repository fills that gap for Azure DevOps: a weekly pipeline that pins
vulnerable transitive NuGet packages and opens a pull request per repository.
 
| File | Purpose |
| --- | --- |
| `pin-transitive-vulnerabilities.ps1` | The script: finds and pins vulnerable transitive packages, opens the PRs |
| `pin-transitive-vulnerabilities.yml` | Azure Pipelines definition: weekly schedule, parameters, SDKs, feed authentication |
 
## How it works
 
For every repository in the Azure DevOps project, on its default branch, the script
runs `dotnet package update --vulnerable` on each project that has vulnerable
transitive packages. That adds a direct reference at the lowest version without known
vulnerabilities. The result goes to one pull request per repository, which is never
auto-completed.
 
## Features
 
- **Official tooling**: pins with `dotnet package update --vulnerable`, no custom
  version logic.
- **Pin comments**: every new pin gets an XML comment with the GitHub advisory URL and
  the packages that require it, so pins are easy to find and remove later
  (search for `Security pin`).
- **Severity filter**: only fix high and critical advisories by default, or choose
  low, moderate or critical.
- **Repository selection**: include and exclude repositories by name or wildcard
  pattern (`MyCompany.Api.*`).
- **Dry run**: pins in local clones and shows the diff and the PR that would be
  created, without pushing anything.
- **Safe PR updates**: an open PR is only updated when the pins change, never when
  someone added a commit by hand. A PR that is no longer needed is abandoned.
- **Custom nuget.config**: use one nuget.config for every project instead of the
  repositories' own.
- **Central Package Management**: supported with transitive pinning enabled.
- **Projects with warnings as errors**: audit warnings stay warnings during the run,
  so `TreatWarningsAsErrors` doesn't block the fix. Repositories are not changed.
- **Clear results**: every problem is a pipeline warning, and the run ends as
  *SucceededWithIssues*.
 
## Setup
 
1. Add both files to a repository in the Azure DevOps project, plus a
   `nuget.config` with your feeds (optional, see the `nuGetConfig` parameter).
2. Create a pipeline from `pin-transitive-vulnerabilities.yml`.
3. Add a secret pipeline variable `AZURE_DEVOPS_TOKEN`: a PAT with scope
   *Code (Read & Write)*. Commits and PRs are made under its identity.
4. Give the pipeline's build service identity the *Feed Reader* role on every
   private Azure Artifacts feed the repositories use.
5. Run it once with *Dry run* on to check the result.
 
## Pipeline parameters
 
| Parameter | Default | Description |
| --- | --- | --- |
| `dryRun` | `no` | `yes` shows what would happen, with debug logging |
| `nuGetConfig` | `nuget.config` | nuget.config in this repository that every project uses; empty for the repositories' own |
| `minimumSeverity` | `high` | `low`, `moderate`, `high` or `critical` |
| `includeRepositories` | `['*']` | Repository names or patterns to process |
| `excludeRepositories` | `[]` | Repository names or patterns to skip; the pipeline's own repository is always skipped |
 
Scheduled runs (Sunday 03:00 UTC) use the defaults.
 
## Running the script directly
 
Requires PowerShell 7, the .NET 10 SDK or newer, and the Azure CLI with the
`azure-devops` extension.
 
```powershell
$env:AZURE_DEVOPS_TOKEN = '<PAT>'
./pin-transitive-vulnerabilities.ps1 `
    -OrganizationUrl https://dev.azure.com/contoso `
    -Project MyProject `
    -IncludeRepository 'MyService.*' `
    -DryRun -LogLevel debug
```
 
| Parameter | Default | Description |
| --- | --- | --- |
| `-OrganizationUrl` | the pipeline's organization | Azure DevOps organization URL |
| `-Project` | (required) | Project whose repositories are scanned |
| `-IncludeRepository` | `*` | Repository names or wildcard patterns to process |
| `-ExcludeRepository` | none | Repository names or wildcard patterns to skip |
| `-MinimumSeverity` | `high` | Lowest advisory severity to fix |
| `-NuGetConfig` | none | nuget.config to use instead of the repositories' own |
| `-PinBranch` | `renovate/transitive-security-pins` | Branch the PRs are opened from |
| `-DryRun` | off | Don't push or create PRs |
| `-LogLevel` | `info` | `debug` shows every command, its output and the full diff |
 
See the comments at the top of the script for details.
 
## Known limitations
 
- **NU1605**: when a parent and its dependency are both vulnerable, their lowest fixes
  can conflict. The project is skipped with a warning; pin the parent by hand.
- **Central Package Management without transitive pinning**: skipped with a warning.
  Set `CentralPackageTransitivePinningEnabled` to `true` to include it.
- **Vulnerable direct packages** in a project that gets pins are upgraded too.
  Renovate may propose the same change.
 
