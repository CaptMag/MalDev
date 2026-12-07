function
DisableDefender
{

    Get-MpComputerStatus | Select-Object IsTamperProtected, RealTimeProtectionEnabled # check status before

    Set-MpPreference -DisableRealtimeMonitoring $true
    Set-MpPreference -DisableTamperProtection $true # doesn't work always
    Set-MpPreference -SubmitSamplesConsent NeverSend
    Set-MpPreference -MAPSReporting Disable

    Get-MpComputerStatus | Select-Object IsTamperProtected, RealTimeProtectionEnabled

}

function
Main
{

    $IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $IsAdmin) 
    {

        $scriptpath = $PSCommandPath

        Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy RemoteSigned -File `"$scriptpath`""
        exit

    }

    DisableDefender

}

Main