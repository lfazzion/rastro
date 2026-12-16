# Gera THIRD-PARTY-NOTICES.txt com as licenças das bibliotecas que entram no Rastro.exe.
# Rode depois de mudar dependências: powershell -File scripts\gerar-licencas.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)

# Só dependências reais do executável para Windows: nada de build, testes ou outros sistemas.
$used = cargo tree --locked --target x86_64-pc-windows-msvc -e normal,no-proc-macro --prefix none -f '{p}' |
    ForEach-Object { ($_ -split ' ')[0..1] -join ' ' -replace ' v', ' ' } |
    Where-Object { $_ -notmatch '^rastro ' } | Sort-Object -Unique
if ($LASTEXITCODE) { throw 'cargo tree falhou' }

$packages = @{}
$metadata = cargo metadata --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc | Out-String | ConvertFrom-Json
foreach ($package in $metadata.packages) { $packages["$($package.name) $($package.version)"] = $package }

$groups = [ordered]@{}
function Add-License([string]$Text, [string]$Owner) {
    $text = ($Text -replace "`r", '').Trim()
    $key = $text -replace '\s+', ' '
    if (-not $groups.Contains($key)) {
        $groups[$key] = @{ Text = $text; Owners = New-Object Collections.Generic.List[string] }
    }
    if (-not $groups[$key].Owners.Contains($Owner)) { $groups[$key].Owners.Add($Owner) }
}

# Textos de referência para pacotes publicados sem o arquivo de licença.
$licenseDir = Join-Path (rustc --print sysroot) 'share\doc\rust\licenses'
$missing = @()
foreach ($name in $used) {
    $package = $packages[$name]
    $folder = Split-Path $package.manifest_path
    $files = @(Get-ChildItem $folder -File | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING|UNLICENSE|NOTICE)' })
    # Quando o autor deixa escolher, vale a licença MIT.
    if ($package.license -match 'MIT' -and $package.license -notmatch ' AND ') {
        $mit = @($files | Where-Object { $_.Name -match 'MIT' })
        if ($mit) { $files = $mit }
    }
    $files += @(Get-ChildItem $folder -Recurse -File -Filter '*.txt' | Where-Object { $_.Directory.Name -eq 'fonts' })
    if ($files) {
        foreach ($file in $files) { Add-License ([IO.File]::ReadAllText($file.FullName)) $name }
        continue
    }
    $authors = if ($package.authors) { $package.authors -replace '\s*<[^>]*>', '' -join ', ' } else { "autores de $($package.name)" }
    $id = @('MIT', 'Apache-2.0', 'BSL-1.0', 'Zlib', 'ISC') | Where-Object { $package.license -match [regex]::Escape($_) } | Select-Object -First 1
    $reference = if ($id) { Join-Path $licenseDir "$id.txt" }
    if ($id -eq "BSL-1.0") { $reference = Join-Path $PSScriptRoot "licencas\BSL-1.0.txt" }
    if (-not $reference -or -not (Test-Path $reference)) { $missing += "$name ($($package.license))"; continue }
    $text = [IO.File]::ReadAllText($reference)
    if ($id -eq 'MIT') { $text = $text -replace 'Copyright \(c\) <year> <copyright holders>', "Copyright (c) $authors" }
    Add-License $text $name
}
if ($missing) { throw "Sem texto de licença: $($missing -join '; ')" }

$std = [IO.File]::ReadAllText((Join-Path $licenseDir 'MIT.txt')) -replace 'Copyright \(c\) <year> <copyright holders>', 'Copyright (c) The Rust Project Contributors'
Add-License $std 'Biblioteca padrão do Rust'

$line = '=' * 78
$out = New-Object Text.StringBuilder
[void]$out.Append("Licenças de terceiros`n`nO Rastro.exe inclui as bibliotecas e fontes abaixo. As licenças delas exigem que`neste aviso acompanhe o programa.`n")
foreach ($group in $groups.Values) {
    [void]$out.Append("`n$line`n$($group.Owners -join "`n")`n$line`n`n$($group.Text)`n")
}
[IO.File]::WriteAllText((Join-Path (Get-Location) 'THIRD-PARTY-NOTICES.txt'), $out.ToString())
"$($used.Count) bibliotecas, $($groups.Count) textos de licença"
