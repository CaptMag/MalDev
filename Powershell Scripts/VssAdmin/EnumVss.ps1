function 
EnumerateDrives 
{
    

    [System.IO.DriveInfo]::GetDrives() | Where-Object {$_.DriveType -ne 'Network'}


    
}

function
ListAllShadowCopies
{

    $ShadowCopies = Get-CimInstance -ClassName Win32_ShadowCopy

    foreach ($shadow in $ShadowCopies)
    {

        Write-Host ("Shadow Copy ID: {0}" -f $Shadow.ID)
        Write-Host ("Volume:         {0}" -f $Shadow.VolumeName)
        Write-Host ("Created:        {0}" -f $Shadow.InstallDate)
        Write-Host ("Device Path:    {0}" -f $Shadow.DeviceObject)

    }

}

function
Main
{

    #EnumerateDrives

    $scriptpath = $PSCommandPath

    $IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $IsAdmin) 
    {

        $scriptpath = $PSCommandPath

        Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy RemoteSigned -File `"$scriptpath`""
        exit

    }

    ListAllShadowCopies

}

Main