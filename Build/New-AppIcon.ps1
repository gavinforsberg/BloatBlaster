#Requires -Version 5.1
# Recreate the checked-in Windows icon from its vector paths. Run with powershell.exe -STA.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase

function New-IconFrame {
    param([int]$Size)
    $visual = [Windows.Media.DrawingVisual]::new()
    $drawing = $visual.RenderOpen()
    try {
        $drawing.PushTransform([Windows.Media.ScaleTransform]::new($Size/256, $Size/256))
        $tile = [Windows.Rect]::new(6,6,244,244)
        $blue = [Windows.Media.LinearGradientBrush]::new(
            [Windows.Media.ColorConverter]::ConvertFromString('#347DFF'),
            [Windows.Media.ColorConverter]::ConvertFromString('#1541C0'), 75.0)
        $blue.GradientStops.Add([Windows.Media.GradientStop]::new(
            [Windows.Media.ColorConverter]::ConvertFromString('#255ADE'), 0.62))
        $drawing.DrawRoundedRectangle($blue, $null, $tile, 56, 56)
        $streaks = [Windows.Media.Geometry]::Parse(
            'M 68,79 H 103 L 95,93 H 60 Z M 42,108 H 87 L 79,122 H 34 Z M 53,137 H 71 L 63,151 H 45 Z')
        $drawing.DrawGeometry([Windows.Media.Brushes]::PaleTurquoise, $null, $streaks)
        $bolt = [Windows.Media.Geometry]::Parse('M 139,40 H 204 L 150,110 H 211 L 88,225 L 123,145 H 81 Z')
        $drawing.DrawGeometry([Windows.Media.Brushes]::White, $null, $bolt)
        $drawing.Pop()
    } finally { $drawing.Close() }

    $bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new($Size,$Size,96,96,[Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($visual)
    $encoder = [Windows.Media.Imaging.PngBitmapEncoder]::new()
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $stream = [IO.MemoryStream]::new()
    try {
        $encoder.Save($stream)
        return ,$stream.ToArray()
    } finally { $stream.Dispose() }
}

$sizes = @(16,20,24,32,40,48,64,96,128,256)
$images = @{}
foreach ($size in $sizes) { $images[$size] = New-IconFrame $size }
$icon = Join-Path $PSScriptRoot '..\GUI\BloatBlaster.ico'
$writer = [IO.BinaryWriter]::new([IO.File]::Create($icon))
try {
    # ICONDIR followed by one 16-byte ICONDIRENTRY per PNG. Size zero means 256 pixels.
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    foreach ($size in $sizes) {
        $writer.Write([byte]($size % 256))
        $writer.Write([byte]($size % 256))
        $writer.Write([uint16]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([int]$images[$size].Length)
        $writer.Write([int]$offset)
        $offset += $images[$size].Length
    }
    foreach ($size in $sizes) { $writer.Write([byte[]]$images[$size]) }
} finally { $writer.Dispose() }
