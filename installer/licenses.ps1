# Collects the licenses of the Rust packages built into hproxee; most require a copy of their text.
param([Parameter(Mandatory)][string]$OutFile, [string]$Cargo = 'cargo', [string]$Platform = 'x86_64-pc-windows-msvc')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$json = & $Cargo metadata --format-version 1 --locked --filter-platform $Platform --manifest-path "$root/Cargo.toml"
if ($LASTEXITCODE) { throw 'cargo metadata failed' }
$meta = ($json -join "`n") | ConvertFrom-Json
$used = @{}; $meta.resolve.nodes | ForEach-Object { $used[$_.id] = $true }
$packages = $meta.packages | Where-Object { $used[$_.id] -and $_.name -ne 'hproxee' } | Sort-Object name, version
$out = New-Object Collections.Generic.List[string]
$out.Add("hproxee contains the Rust packages below. Their license texts follow the list.`r`nWhere a package offers a choice that includes Apache-2.0 and has no text of its own, Apache-2.0 is used.`r`n")
$texts = [ordered]@{}
foreach ($p in $packages) {
    $out.Add("$($p.name) $($p.version)  [$($p.license)]  $($p.repository)")
    $dir = Split-Path $p.manifest_path
    $files = @(Get-ChildItem $dir -File | Where-Object { $_.Name -match '^(un)?licen[sc]e|^copying|^notice' })
    if (Test-Path "$dir/fonts") { $files += Get-ChildItem "$dir/fonts/*.txt" }
    # Some Mac packages come without the text; these are from where they are developed.
    $kept = "$PSScriptRoot/licenses/$(($p.repository -split '/')[-1]).txt"
    if (-not $files -and (Test-Path $kept)) { $files = @(Get-Item $kept) }
    if (-not $files -and $p.license -notmatch 'Apache-2.0') { throw "no license text for $($p.name)" }
    foreach ($f in $files) {
        $t = [IO.File]::ReadAllText($f.FullName).Replace("`r`n", "`n").Trim()
        if (-not $texts.Contains($t)) { $texts[$t] = New-Object Collections.Generic.List[string] }
        $texts[$t].Add("$($p.name) ($($f.Name))")
    }
}
foreach ($t in $texts.Keys) {
    $out.Add("`r`n$('=' * 80)`r`n$($texts[$t] -join ', ')`r`n$('=' * 80)`r`n`r`n" + $t.Replace("`n", "`r`n"))
}
[IO.File]::WriteAllText($OutFile, ($out -join "`r`n") + "`r`n")
Write-Host "$($packages.Count) packages, $($texts.Count) license texts"
