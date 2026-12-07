function
AddDefenderExclusion
{

    $FileOrFolderPath       = Read-Host "Enter file/folder path (e.g. C:\MyApp)"
    $ProcessToBeExcluded    = Read-Host "Enter process name (e.g. MyApp.exe)"
    $ExtensionToBeExcluded  = Read-Host "Enter file extension (e.g. .log)"

    if (
    [string]::IsNullOrWhiteSpace($FileOrFolderPath) -and
    [string]::IsNullOrWhiteSpace($ProcessToBeExcluded) -and
    [string]::IsNullOrWhiteSpace($ExtensionToBeExcluded)
    )
    {
        Write-Host "No parameters supplied! Exiting!"
        return $false
    }

    [boolean] $ExclusionAdded = $false

    if (-not [string]::IsNullOrWhiteSpace($FileOrFolderPath))
    {

        Add-MpPreference -ExclusionPath $FileOrFolderPath
        $ExclusionAdded = $true

    }

    if (-not [string]::IsNullOrWhiteSpace($ProcessToBeExcluded))
    {

        Add-MpPreference -ExclusionProcess $ProcessToBeExcluded
        $ExclusionAdded = $true

    }

    if (-not [string]::IsNullOrWhiteSpace($ExtensionToBeExcluded))
    {

        Add-MpPreference -ExclusionExtension $ExtensionToBeExcluded
        $ExclusionAdded = $true

    }

    return $ExclusionAdded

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

    AddDefenderExclusion

}

Main