param([string]$PublishDir = "$PSScriptRoot\publish", [switch]$Installer)
$ErrorActionPreference='Stop'
function Invoke-BuildStep {
    param([string]$Program,[string[]]$Parameters)
    & $Program @Parameters
    if($LASTEXITCODE -ne 0){throw "$Program failed ($LASTEXITCODE)"}
}
Push-Location $PSScriptRoot
try {
    Push-Location src/ui
    try {
        Invoke-BuildStep npm.cmd @('ci','--no-fund')
        Invoke-BuildStep npm.cmd @('run','build')
    } finally {Pop-Location}
    Invoke-BuildStep dotnet @('build','-c','Release')
    Invoke-BuildStep dotnet @('test','-c','Release')
    $PublishDir=[IO.Path]::GetFullPath($PublishDir)
    $options=@('-c','Release','-r','win-x64','--self-contained','true')
    Invoke-BuildStep dotnet (@('publish','src/FmXRay.Desktop')+$options+@('-o',$PublishDir))
    Invoke-BuildStep dotnet (@('publish','src/FmXRay.SandboxAgent')+$options+@('-p:PublishSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true','-p:EnableCompressionInSingleFile=true','-o',"$PublishDir\agent"))
    if($Installer){
        $iscc=@("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe","$([Environment]::GetFolderPath('ProgramFilesX86'))\Inno Setup 6\ISCC.exe") | Where-Object {Test-Path $_} | Select-Object -First 1
        if(!$iscc){$iscc='ISCC.exe'}
        Invoke-BuildStep $iscc @('/Q',"/DPublishDir=$PublishDir",'installer/setup.iss')
    }
} finally {Pop-Location}
