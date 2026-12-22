param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[0-9a-fA-F]{64}$')]
  [string] $VideoHash,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[0-9]+$')]
  [string] $CredentialSecret,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[0-9]+$')]
  [string] $NullifierSecret,

  [string] $OutputDir = "",

  [ValidatePattern('^[0-9]+$')]
  [string] $VerifierScope = "0",

  [ValidateRange(0, [int]::MaxValue)]
  [int] $Epoch = 0
)

$ErrorActionPreference = "Stop"

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
if ($repo -notmatch "^([A-Za-z]):\\(.*)$") {
  throw "Expected a Windows absolute path, got $repo"
}

$drive = $Matches[1].ToLower()
$rest = $Matches[2] -replace "\\", "/"
$wslRepo = "/mnt/$drive/$rest"

$wslOutput = ""
if ($OutputDir) {
  $resolvedOutput = (Resolve-Path -LiteralPath $OutputDir -ErrorAction SilentlyContinue)
  if ($resolvedOutput) {
    $outputPath = $resolvedOutput.Path
  }
  else {
    $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
    New-Item -ItemType Directory -Force -Path $outputPath | Out-Null
  }

  if ($outputPath -notmatch "^([A-Za-z]):\\(.*)$") {
    throw "Expected a Windows absolute output path, got $outputPath"
  }
  $outDrive = $Matches[1].ToLower()
  $outRest = $Matches[2] -replace "\\", "/"
  $wslOutput = "/mnt/$outDrive/$outRest"
}

$pathEntries = @("'$wslRepo/zk/noir/tools'")
$pathSetup = @(
  "if [ -n `"`${NARGO_BIN:-}`" ]; then PATH=`"`$(dirname `"`$NARGO_BIN`"):`$PATH`"; fi",
  "if [ -n `"`${BB_BIN:-}`" ]; then PATH=`"`$(dirname `"`$BB_BIN`"):`$PATH`"; fi",
  "if [ -d `"`$HOME/.nargo/bin`" ]; then PATH=`"`$HOME/.nargo/bin:`$PATH`"; fi",
  "if [ -d `"`$HOME/.bb`" ]; then PATH=`"`$HOME/.bb:`$PATH`"; fi",
  "export PATH=$($pathEntries -join ':'):`"`$PATH`"",
  "if ! command -v nargo >/dev/null 2>&1; then echo 'nargo not found on PATH or in `$HOME/.nargo/bin; install the version pinned in zk/toolchain.lock.json' >&2; exit 4; fi",
  "if ! command -v bb >/dev/null 2>&1; then echo 'bb not found on PATH or in `$HOME/.bb; install the version pinned in zk/toolchain.lock.json' >&2; exit 4; fi"
) -join "; "

$cmd = "chmod +x '$wslRepo/zk/noir/tools/jq'; $pathSetup; cd '$wslRepo'; python3 zk/tools/build_circuits.py generate silent_witness '$VideoHash' '$CredentialSecret' '$NullifierSecret'"
if ($wslOutput) {
  $cmd += " --output-dir '$wslOutput'"
}
$cmd += " --verifier-scope '$VerifierScope' --epoch '$Epoch'"

wsl bash -lc $cmd
