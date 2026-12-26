'--- Win32_USBController ---'
Get-CimInstance Win32_USBController | ForEach-Object { "{0} | {1}" -f $_.Name, $_.DeviceID }
'--- PnP USB controllers ---'
Get-PnpDevice -Class USB -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'xHCI|Host Controller' } | ForEach-Object { "{0} | {1} | {2}" -f $_.Status, $_.FriendlyName, $_.InstanceId }
'--- IP ---'
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | ForEach-Object { "{0}/{1} {2}" -f $_.IPAddress,$_.PrefixLength,$_.InterfaceAlias }
