$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem, System.Drawing

$stage = [IO.Path]::GetFullPath($env:SDK_STAGE).TrimEnd('\')
$major = $env:SDK_MAJOR
if ($major -notmatch '^\d+$') {
    throw 'A valid SDK_MAJOR is required.'
}

function Write-KernelNameArchive([string]$source, [string]$destination, [switch]$Project) {
    $destination = [IO.Path]::GetFullPath($destination)
    if ($destination.StartsWith("$stage\", [StringComparison]::OrdinalIgnoreCase)) {
        throw "The output must be outside the SDK staging directory. $destination"
    }
    $files = [IO.Directory]::GetFiles($source, '*', [IO.SearchOption]::AllDirectories)
    if (!$files.Length -or ($Project -and !($files -like '*.vstemplate'))) {
        throw "Missing SDK package inputs in $source"
    }
    $temporary = "$destination.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $archive = [IO.Compression.ZipFile]::Open($temporary, [IO.Compression.ZipArchiveMode]::Create)
        try {
            if ($Project) {
                $stream = $archive.CreateEntry('KernelName.ico').Open()
                try { [Drawing.SystemIcons]::Application.Save($stream) }
                finally { $stream.Dispose() }
            }
            foreach ($file in $files) {
                $relative = $file.Substring($source.Length + 1).Replace('\', '/')
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $archive, $file, $relative, [IO.Compression.CompressionLevel]::Fastest)
            }
        } finally {
            $archive.Dispose()
        }
        if ([IO.File]::Exists($destination)) {
            [IO.File]::Replace($temporary, $destination, [NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $destination)
        }
    } finally {
        if ([IO.File]::Exists($temporary)) { Remove-Item -LiteralPath $temporary }
    }
}

foreach ($template in Get-ChildItem -LiteralPath "$stage\build\$major\visualstudio\templates" -Directory) {
    $output = Join-Path $env:SDK_TEMPLATES "KernelName-$($template.Name).zip"
    Write-KernelNameArchive $template.FullName $output -Project
}
Write-KernelNameArchive $stage $env:SDK_ARCHIVE
