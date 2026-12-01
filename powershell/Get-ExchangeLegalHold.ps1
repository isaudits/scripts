#Requires -Modules ExchangeOnlineManagement

[CmdletBinding()]
param(
    [switch]$IncludeInactiveMailboxes
)

# Force the browser sign-in flow on Windows, where newer module versions default to WAM
$connectParams = @{ ShowBanner = $false }
if ((Get-Command Connect-ExchangeOnline).Parameters.ContainsKey('DisableWAM')) {
    $connectParams.DisableWAM = $true
}
Connect-ExchangeOnline @connectParams

try {
    $mailboxParams = @{
        ResultSize = 'Unlimited'
        Filter     = 'LitigationHoldEnabled -eq $true'
        Properties = 'LitigationHoldDate', 'RetentionComment'
    }
    if ($IncludeInactiveMailboxes) {
        $mailboxParams.IncludeInactiveMailbox = $true
    }

    Get-EXOMailbox @mailboxParams |
        Sort-Object DisplayName |
        Select-Object DisplayName,
            @{ Name = 'UPN'; Expression = { $_.UserPrincipalName } },
            @{ Name = 'HoldDate'; Expression = { $_.LitigationHoldDate } },
            @{ Name = 'Comments'; Expression = { $_.RetentionComment } } |
        Format-Table -AutoSize -Wrap
}
finally {
    Disconnect-ExchangeOnline -Confirm:$false
}
