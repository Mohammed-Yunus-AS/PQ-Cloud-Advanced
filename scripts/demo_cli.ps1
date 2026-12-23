# End-to-end PQ-Cloud smoke demo for Windows PowerShell.
# Uses the classical ECC-AESGCM suite deliberately so it works without native liboqs.
# This validates the application workflow, not post-quantum cryptography.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$oldLocation = Get-Location
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("pqcloud-demo-" + [guid]::NewGuid().ToString('N'))
$passWasSet = -not [string]::IsNullOrWhiteSpace($env:PQCLOUD_PASSPHRASE)

function Invoke-PQCloud {
    # Pass the complete CLI argument list as one explicit array. This prevents
    # PowerShell from interpreting CLI flags such as -o as function parameters.
    param([Parameter(Mandatory = $true)][string[]]$CliArgs)
    & python -m pqcloud @CliArgs
    if ($LASTEXITCODE -ne 0) {
        throw "PQ-Cloud command failed with exit code ${LASTEXITCODE}: python -m pqcloud $($CliArgs -join ' ')"
    }
}

try {
    if (-not $passWasSet) {
        $secure = Read-Host 'Enter a demo passphrase (minimum 10 characters)' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $env:PQCLOUD_PASSPHRASE = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    if ($env:PQCLOUD_PASSPHRASE.Length -lt 10) { throw 'PQCLOUD_PASSPHRASE must be at least 10 characters.' }

    New-Item -ItemType Directory -Path $work | Out-Null
    Set-Location $repo
    Write-Host "Demo workspace: $work" -ForegroundColor Cyan

    Invoke-PQCloud -CliArgs @('keygen', 'alice', '--out', $work, '--classical')
    Invoke-PQCloud -CliArgs @('keygen', 'bob', '--out', $work, '--classical')

    $inputPath = Join-Path $work 'sample.bin'
    $payload = New-Object byte[] (512 * 1024 + 137)
    $rng = [System.Random]::new(2026)
    $rng.NextBytes($payload)
    [System.IO.File]::WriteAllBytes($inputPath, $payload)

    $cipherPath = Join-Path $work 'sample.pqc'
    Invoke-PQCloud -CliArgs @('encrypt', $inputPath, '-o', $cipherPath, '--from', (Join-Path $work 'alice.id'), '--to', (Join-Path $work 'bob.pub'), '--suite', 'ECC-AESGCM')
    Invoke-PQCloud -CliArgs @('decrypt', $cipherPath, '-o', (Join-Path $work 'recovered.bin'), '--as', (Join-Path $work 'bob.id'), '--sender', (Join-Path $work 'alice.pub'))

    $originalHash = (Get-FileHash -Algorithm SHA256 $inputPath).Hash
    $recoveredHash = (Get-FileHash -Algorithm SHA256 (Join-Path $work 'recovered.bin')).Hash
    if ($originalHash -ne $recoveredHash) { throw 'Local encrypt/decrypt SHA-256 comparison failed.' }
    Write-Host 'PASS: local encryption/decryption verified by full-file SHA-256.' -ForegroundColor Green

    $storePath = Join-Path $work 'vault'
    $uploadOutput = & python -m pqcloud vault --store $storePath upload $inputPath --from (Join-Path $work 'alice.id') --to (Join-Path $work 'bob.pub') --suite ECC-AESGCM
    if ($LASTEXITCODE -ne 0) { throw 'Vault upload failed.' }
    $uploadOutput | ForEach-Object { Write-Host $_ }
    $idLine = $uploadOutput | Where-Object { $_ -match '^object id\s+' } | Select-Object -Last 1
    if (-not $idLine) { throw 'Could not read object ID from vault upload output.' }
    $objectId = ($idLine -replace '^object id\s+', '').Trim()

    Invoke-PQCloud -CliArgs @('vault', '--store', $storePath, 'list')
    Invoke-PQCloud -CliArgs @('vault', '--store', $storePath, 'audit', $objectId, '-k', '8')
    $vaultOutputPath = Join-Path $work 'vault-recovered.bin'
    Invoke-PQCloud -CliArgs @('vault', '--store', $storePath, 'download', $objectId, '-o', $vaultOutputPath, '--as', (Join-Path $work 'bob.id'))
    $vaultHash = (Get-FileHash -Algorithm SHA256 $vaultOutputPath).Hash
    if ($originalHash -ne $vaultHash) { throw 'Vault download SHA-256 comparison failed.' }

    Write-Host ''
    Write-Host 'SUCCESS: encryption, decryption, local vault upload, indexed Merkle audit, and vault download all passed.' -ForegroundColor Green
    Write-Host 'NOTE: This uses the classical fallback suite; it is not a post-quantum validation run.' -ForegroundColor Yellow
}
finally {
    Set-Location $oldLocation
    if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    if (-not $passWasSet) { Remove-Item Env:PQCLOUD_PASSPHRASE -ErrorAction SilentlyContinue }
}
