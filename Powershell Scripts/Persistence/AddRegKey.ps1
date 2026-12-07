function
AddRegistryStartupKey
{

    param
    (
        [Parameter(Mandatory = $true)]
        [string] $ExecutablePath
    )

    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf))
    {
        Write-Host "Executable not found: $ExecutablePath"
        return
    }

    $RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

    New-Item -Path $RegPath -Force

    New-ItemProperty -Path $RegPath -Name WindowsSecurityUpdate -Value $ExecutablePath -PropertyType String -Force

}

function
Main
{

    $ExecutablePath = Read-Host "Enter Exe Path: "

    AddRegistryStartupKey -ExecutablePath $ExecutablePath

}

Main