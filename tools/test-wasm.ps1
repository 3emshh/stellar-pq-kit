# Builds the release wasm, then runs every test, the ignored wasm tests
# included. Stops at the first step that fails.
#
# Usage: powershell -ExecutionPolicy Bypass -File tools/test-wasm.ps1

Set-StrictMode -Version Latest
# Stops on a missing command. Exit codes of native commands are checked below.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

stellar contract build --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cargo test --locked -- --include-ignored
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
