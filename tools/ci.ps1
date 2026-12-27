param([switch]$Sanitize)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
function Invoke-CenterraStep {
    param([string] $Tool, [string[]] $Arguments)
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed with exit code $LASTEXITCODE" }
}
Invoke-CenterraStep cmake @('--preset','vs2022')
foreach ($configuration in 'Release','Debug','RelWithDebInfo') {
    Invoke-CenterraStep cmake @('--build','--preset',$configuration,'--','/m:1','/nr:false')
    Invoke-CenterraStep ctest @('--preset',$configuration)
}
if ($Sanitize) {
    Invoke-CenterraStep cmake @('--preset','asan')
    Invoke-CenterraStep cmake @('--build','--preset','asan','--','/m:1','/nr:false')
    Invoke-CenterraStep ctest @('--preset','asan')
}
