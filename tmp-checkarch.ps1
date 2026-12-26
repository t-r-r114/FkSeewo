$p = (Get-Process SeewoServiceAssistant)[0].Path
$fs = [IO.File]::OpenRead($p)
$br = New-Object IO.BinaryReader($fs)
$fs.Position = 0x3C
$off = $br.ReadInt32()
$fs.Position = $off + 4
$m = $br.ReadUInt16()
$fs.Close()
Write-Output ("{0} machine=0x{1:X4}" -f $p, $m)
