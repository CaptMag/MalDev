function
DeleteShadowCopies
{

    Get-CimInstance -ClassName Win32_ShadowCopy | Remove-CimInstance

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

    DeleteShadowCopies

}

Main