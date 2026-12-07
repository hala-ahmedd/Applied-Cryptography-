$ErrorActionPreference = "Stop"

python pki_setup.py
if ($LASTEXITCODE -ne 0) { throw "PKI setup failed." }

$tests = @(
    "test_aes_gcm.py",
    "test_crypto.py",
    "test_crypto_audit.py",
    "test_integrity_log.py",
    "test_client_server.py",
    "test_idle_timeout.py"
)

foreach ($test in $tests) {
    Write-Host "`n===== $test =====" -ForegroundColor Cyan
    python $test
    if ($LASTEXITCODE -ne 0) { throw "$test failed." }
}

Write-Host "`n===== Algorithm audit certificate =====" -ForegroundColor Cyan
python crypto_audit.py
if ($LASTEXITCODE -ne 0) { throw "Algorithm audit failed." }

python verify_log.py
if ($LASTEXITCODE -ne 0) { throw "Transaction-log verification failed." }

Write-Host "`nAll Milestone 3 and 4 tests passed." -ForegroundColor Green
