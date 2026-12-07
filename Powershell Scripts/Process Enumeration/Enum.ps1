function
Get-ProcessId
{

    param([string] $ProcessName)

    $Process = Get-Process -Name $ProcessName
    if ($null -eq $Process)
    {
        Write-Host ("Failed To Find Process: {0}!" -f $ProcessName)
        return
    }

    foreach ($proc in $Process) 
    {
        Write-Host ("Process Name: {0}" -f $proc.ProcessName)
        Write-Host ("Process ID:   {0}" -f $proc.Id)
    }

}

function
Main 
{
    
    $name = Read-Host "Enter a process name (ex. notepad)"

    Get-ProcessId -ProcessName $name
    
}

Main