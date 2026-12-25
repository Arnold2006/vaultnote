# Laver src\VaultNote.App\Assets\vaultnote.ico ud fra assets\vaultnote-icon.jpg.
# Størrelser: 16, 24, 32, 48, 64 (DIB) og 128, 256 (PNG).
# Brug:  powershell -ExecutionPolicy Bypass -File tools\make-icon.ps1
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\assets\vaultnote-icon.jpg'),
    [string]$Output = (Join-Path $PSScriptRoot '..\src\VaultNote.App\Assets\vaultnote.ico')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$sizes = 16, 24, 32, 48, 64, 128, 256
$sourcePath = (Resolve-Path $Source).Path
$outputPath = [System.IO.Path]::GetFullPath($Output)
$null = New-Item -ItemType Directory -Force -Path (Split-Path $outputPath)

$src = [System.Drawing.Image]::FromFile($sourcePath)
try {
    $frames = New-Object System.Collections.Generic.List[object]
    foreach ($size in $sizes) {
        $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $attr = New-Object System.Drawing.Imaging.ImageAttributes
        $attr.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
        $destRect = New-Object System.Drawing.Rectangle(0, 0, $size, $size)
        $g.DrawImage($src, $destRect, 0, 0, $src.Width, $src.Height, [System.Drawing.GraphicsUnit]::Pixel, $attr)
        $attr.Dispose()
        $g.Dispose()

        if ($size -ge 128) {
            $ms = New-Object System.IO.MemoryStream
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            $data = $ms.ToArray()
            $ms.Dispose()
        }
        else {
            $rect = New-Object System.Drawing.Rectangle(0, 0, $size, $size)
            $bits = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
            $stride = $bits.Stride
            $raw = New-Object byte[] ($stride * $size)
            [System.Runtime.InteropServices.Marshal]::Copy($bits.Scan0, $raw, 0, $raw.Length)
            $bmp.UnlockBits($bits)

            $xorSize = $size * $size * 4
            $andStride = [int]([Math]::Floor(($size + 31) / 32) * 4)
            $andSize = $andStride * $size

            $ms = New-Object System.IO.MemoryStream
            $bw = New-Object System.IO.BinaryWriter($ms)
            $bw.Write([uint32]40)                        # biSize
            $bw.Write([int32]$size)                      # biWidth
            $bw.Write([int32]($size * 2))                # biHeight (XOR + AND)
            $bw.Write([uint16]1)                         # biPlanes
            $bw.Write([uint16]32)                        # biBitCount
            $bw.Write([uint32]0)                         # biCompression = BI_RGB
            $bw.Write([uint32]($xorSize + $andSize))     # biSizeImage
            $bw.Write([int32]0)                          # biXPelsPerMeter
            $bw.Write([int32]0)                          # biYPelsPerMeter
            $bw.Write([uint32]0)                         # biClrUsed
            $bw.Write([uint32]0)                         # biClrImportant
            for ($y = $size - 1; $y -ge 0; $y--) {
                $bw.Write($raw, $y * $stride, $size * 4)
            }
            # AND-maske: nuller. Alpha-kanalen styrer gennemsigtigheden.
            $bw.Write((New-Object byte[] $andSize))
            $bw.Flush()
            $data = $ms.ToArray()
            $bw.Dispose()
            $ms.Dispose()
        }

        $bmp.Dispose()
        $frames.Add(@{ Size = $size; Data = $data })
    }
}
finally {
    $src.Dispose()
}

$fs = [System.IO.File]::Create($outputPath)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([uint16]0)                    # reserved
$bw.Write([uint16]1)                    # type = ikon
$bw.Write([uint16]$frames.Count)
$offset = 6 + 16 * $frames.Count
foreach ($f in $frames) {
    $dims = [byte]$(if ($f.Size -ge 256) { 0 } else { $f.Size })
    $bw.Write($dims)
    $bw.Write($dims)
    $bw.Write([byte]0)                  # farveantal
    $bw.Write([byte]0)                  # reserveret
    $bw.Write([uint16]1)                # planer
    $bw.Write([uint16]32)               # bit pr. pixel
    $bw.Write([uint32]$f.Data.Length)
    $bw.Write([uint32]$offset)
    $offset += $f.Data.Length
}
foreach ($f in $frames) {
    $bw.Write([byte[]]$f.Data)
}
$bw.Flush()
$bw.Dispose()
$fs.Dispose()

Write-Host "Ikon skrevet: $outputPath ($($frames.Count) størrelser: $($sizes -join ', '))"
