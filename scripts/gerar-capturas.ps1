# Gera as imagens de docs\imagens com dados de exemplo (usuária "Ana"), sem nada do seu computador.
# Rode depois de mudar a interface: powershell -File scripts\gerar-capturas.ps1
# Usa o recurso "demo", que nunca entra no executável publicado, numa pasta de compilação própria.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)

cargo build --locked --release --features demo --target-dir target\demo
if ($LASTEXITCODE) { throw 'a compilação falhou' }

# Pasta própria com "dados" ao lado do executável: o modo portátil não toca nas suas preferências.
$work = Join-Path ([IO.Path]::GetTempPath()) "rastro-capturas-$PID"
New-Item -ItemType Directory -Force (Join-Path $work 'dados') | Out-Null
Copy-Item target\demo\release\rastro.exe $work
$env:RASTRO_SHOT = (Resolve-Path scripts\capturas.txt).Path
try {
    $process = Start-Process -FilePath (Join-Path $work 'rastro.exe') -WorkingDirectory $work -PassThru
    if (-not $process.WaitForExit(180000)) { Stop-Process -Id $process.Id; throw 'as capturas não terminaram em 3 minutos' }
} finally {
    Remove-Item Env:RASTRO_SHOT
}

Add-Type -AssemblyName System.Drawing
foreach ($bmp in Get-ChildItem (Join-Path $work '*.bmp')) {
    $image = [Drawing.Bitmap]::FromFile($bmp.FullName)
    $image.Save((Join-Path docs\imagens ($bmp.BaseName + '.png')), [Drawing.Imaging.ImageFormat]::Png)
    $image.Dispose()
    "docs\imagens\$($bmp.BaseName).png"
}
Remove-Item -Recurse -Force $work
