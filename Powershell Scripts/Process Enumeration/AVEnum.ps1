function
ListAvProducts
{

    $AVList = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct')

    if ($AVList.Count -eq 0)
    {
        Write-Warning ("No AntiVirus Products Detected!")
    }
    else
    {
        Write-Host("Display Names = {0}" -f ($AVList.displayName -join ', '))
    }

}

function
Main
{

    $scriptpath = $PSCommandPath

    $IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $IsAdmin) 
    {

        $scriptpath = $PSCommandPath

        Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy RemoteSigned -File `"$scriptpath`""
        exit

    }

    ListAvProducts

}

Main